import { Call, Events } from "/wails/runtime.js";

const $ = id => document.getElementById(id);
const service = (method, ...args) => Call.ByName("main.Service." + method, ...args);
const native = (method, ...args) => Call.ByName("main.Native." + method, ...args);
const folders = new Map();
let showClipboardStatus = false;
let current, operation, busy = false, refreshing = false, previewID = 0;
const message = e => e?.message || String(e);

function element(tag, text, className = "") {
  const node = document.createElement(tag);
  node.className = className;
  node.textContent = text;
  return node;
}

function button(text, click, cls = "") {
  const node = element("button", text, cls);
  node.onclick = click;
  return node;
}

function draw() {
  $("count").value = folders.size;
  $("empty").hidden = folders.size !== 0;
  $("rows").replaceChildren();
  for (const f of folders.values()) {
    const row = element("div", "", "row");
    const info = element("div", "");
    const name = element("strong", f.name);
    name.title = f.path;
    const path = element("span", f.path);
    path.title = f.path;
    let label = f.state;
    let warn = ["Interrupted", "Unavailable"].includes(label);
    if (f.state === "Timed") {
      const seconds = Math.ceil((f.until - Date.now()) / 1000);
      warn = seconds <= -5;
      label = warn ? "Overdue · check folder" : seconds <= 0 ? "Relocking…" :
        "Unlocked · relocks in " + Math.floor(seconds / 60) + ":" + String(seconds % 60).padStart(2, "0");
    }
    info.append(name, path, element("span", label, warn ? "status warn" : "status"));
    row.append(info);
    if (f.state === "Locked") row.append(button("Browse", () => ask(f, "Browse")));
    if (f.state !== "Unavailable") {
      const op = ["Locked", "Interrupted"].includes(f.state) ? "Unlock" : "Lock";
      row.append(button(f.state === "Timed" ? "Lock now" : op, () => ask(f, op), "primary"));
    }
    const remove = button("×", () => { folders.delete(f.path); draw(); }, "remove");
    remove.title = "Remove from this list";
    remove.setAttribute("aria-label", "Remove " + f.name + " from this list");
    row.append(remove);
    $("rows").append(row);
  }
}

async function refresh() {
  if (refreshing || busy) return;
  refreshing = true;
  try {
    for (const [path, old] of [...folders]) {
      let next;
      try { next = await service("Inspect", path); }
      catch { next = { ...old, state: "Unavailable" }; }
      if (folders.get(path) === old && (old.state !== next.state || next.state === "Timed")) {
        folders.set(path, next);
        draw();
      }
    }
  } finally { refreshing = false; }
}

function ask(folder, op) {
  if (busy || document.querySelector("dialog[open]")) return;
  current = folder;
  operation = op;
  $("credentials").reset();
  $("target").textContent = folder.path;
  $("action").textContent = op + " " + folder.name;
  $("again").hidden = !(op === "Lock" && folder.state === "Unlocked");
  $("confirm").required = !$("again").hidden;
  $("timer").hidden = op !== "Unlock" || folder.state === "Interrupted";
  $("error").textContent = "";
  $("submit").textContent = op;
  $("auth").showModal();
  $("pw").focus();
}

async function add(paths) {
  $("notice").textContent = "";
  for (const path of paths) {
    if (!path) continue;
    try {
      const f = await service("Inspect", path);
      folders.set(path, f);
      draw();
      if (paths.length === 1) ask(f, ["Unlocked", "Timed"].includes(f.state) ? "Lock" : "Unlock");
    } catch { $("notice").textContent = "Choose a folder you can read."; }
  }
}
$("drop").onclick = async () => {
  try { await add([await native("Choose")]); }
  catch (e) { $("notice").textContent = message(e); }
};
Events.On("folders", e => add(e.data.paths));
Events.On("progress", e => {
  const progress = document.querySelector("progress");
  progress.max = e.data.total;
  progress.value = e.data.done;
});

function clearPreview() {
  previewID++;
  $("image").hidden = true;
  $("image").removeAttribute("src");
  $("text").textContent = "";
}

function browse(names) {
  const files = $("files");
  files.replaceChildren();
  clearPreview();
  $("text").textContent = names.length ? "Select a file to preview." : "No files in this vault.";
  for (const name of names) {
    const item = button(name, async () => {
      clearPreview();
      const id = previewID;
      files.querySelector(".selected")?.classList.remove("selected");
      item.classList.add("selected");
      try {
        const result = await service("Preview", name);
        if (id !== previewID) return;
        if (result.image) {
          $("image").src = result.content;
          $("image").hidden = false;
        } else $("text").textContent = result.content || "Empty file";
      } catch (e) { if (id === previewID) $("text").textContent = message(e); }
    });
    files.append(item);
  }
  $("browser").showModal();
}
$("close").onclick = () => $("browser").close();
$("browser").onclose = () => {
  clearPreview();
  $("files").replaceChildren();
  service("CloseViewer");
};
Events.On("expired", () => $("browser").close());
Events.On("hidden", () => {
  $("browser").close();
  if (!busy) $("auth").close();
});
$("auth").oncancel = e => { if (busy) e.preventDefault(); };
$("auth").onclose = () => $("credentials").reset();
$("cancel").onclick = () => $("auth").close();
$("credentials").onsubmit = async e => {
  e.preventDefault();
  if (busy) return;
  if (!$("again").hidden && $("pw").value !== $("confirm").value) {
    $("error").textContent = "Passphrases don’t match.";
    return;
  }
  busy = true;
  const progress = document.querySelector("progress");
  progress.removeAttribute("value");
  progress.hidden = false;
  $("error").textContent = "";
  for (const node of e.target.elements) node.disabled = true;
  try {
    const args = [current.path, $("pw").value];
    $("pw").value = $("confirm").value = "";
    if (operation === "Unlock") args.push($("timer").hidden ? "" : $("duration").value);
    const pending = service(operation, ...args);
    args[1] = "";
    const result = await pending;
    $("auth").close();
    if (operation === "Lock" && result) {
      $("key").textContent = result;
      $("autoClear").checked = true;
      showClipboardStatus = false;
      setWarning(false);
      $("copyStatus").textContent = "";
      $("recovery").showModal();
    } else if (operation === "Browse") browse(result);
  } catch (err) { $("error").textContent = message(err); }
  finally {
    busy = false;
    progress.hidden = true;
    for (const node of e.target.elements) node.disabled = false;
    await refresh();
  }
};

$("copy").onclick = async () => {
  const autoClear = $("autoClear").checked;
  $("copy").disabled = true;
  try {
    const copied = await native("Copy", $("key").textContent, autoClear);
    showClipboardStatus = copied && autoClear;
    $("copyStatus").textContent = !copied ? "Clipboard unavailable." : autoClear
      ? "Copied. VaultLock will clear this key in 30 seconds."
      : "Copied. Auto-clear is off. Clear the clipboard manually.";
  } catch {
    $("copyStatus").textContent = "Clipboard unavailable.";
  } finally {
    $("copy").disabled = false;
  }
};
Events.On("clipboard-status", e => {
  if (showClipboardStatus && $("recovery").open) $("copyStatus").textContent = e.data.message;
});

function setWarning(visible) {
  $("printWarning").hidden = !visible;
  $("print").setAttribute("aria-expanded", String(visible));
  if (visible) $("cancelPrint").focus();
}
$("print").onclick = () => setWarning(true);
$("cancelPrint").onclick = () => { setWarning(false); $("print").focus(); };
$("confirmPrint").onclick = async () => {
  setWarning(false);
  try { await native("Print"); }
  catch { $("copyStatus").textContent = "Couldn’t open the print dialog."; }
};
$("saved").onclick = () => {
  $("recovery").close();
  $("key").textContent = "";
  showClipboardStatus = false;
  setWarning(false);
};
$("recovery").oncancel = e => e.preventDefault();
setInterval(refresh, 1000);
