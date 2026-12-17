#!/usr/bin/env swift
import Foundation

// Optional second argument stages both workflows outside ~/Library/Services.
let args = CommandLine.arguments
guard (2...3).contains(args.count) else {
    print("Usage: swift install-finder.swift /absolute/path/to/vaultlock [staging-directory]")
    exit(2)
}
let fm = FileManager.default
let cli = URL(fileURLWithPath: args[1]).standardizedFileURL.path
guard fm.isExecutableFile(atPath: cli) else {
    print("The CLI must be executable.")
    exit(2)
}
let services = args.count == 3 ? URL(fileURLWithPath: args[2], isDirectory: true) :
    fm.homeDirectoryForCurrentUser.appendingPathComponent("Library/Services")
let actionPath = "/System/Library/Automator/Run Shell Script.action"
let quoted = "'" + cli.replacingOccurrences(of: "'", with: "'\\''") + "'"

func plist(_ value: [String: Any], _ url: URL) throws {
    let bytes = try PropertyListSerialization.data(fromPropertyList: value, format: .xml, options: 0)
    try bytes.write(to: url, options: .atomic)
}

for verb in ["lock", "unlock"] {
    let title = verb.capitalized + " with VaultLock"
    let bundle = services.appendingPathComponent(title + ".workflow")
    let contents = bundle.appendingPathComponent("Contents")
    let command = """
    /usr/bin/osascript - \(quoted) \(verb) "$@" <<'VAULTLOCK'
    on run argv
      set toolPath to item 1 of argv
      set operationName to item 2 of argv
      repeat with folderPath in items 3 thru -1 of argv
        set commandLine to quoted form of toolPath & " " & operationName & " " & quoted form of (contents of folderPath)
        tell application "Terminal"
          activate
          do script commandLine
        end tell
      end repeat
    end run
    VAULTLOCK
    """
    let action: [String: Any] = [
        "AMActionVersion": "2.0.3", "AMApplication": ["Automator"],
        "AMAccepts": ["Container": "List", "Optional": true, "Types": ["com.apple.cocoa.string"]],
        "AMProvides": ["Container": "List", "Types": ["com.apple.cocoa.string"]],
        "ActionBundlePath": actionPath, "ActionName": "Run Shell Script",
        "ActionParameters": ["COMMAND_STRING": command, "shell": "/bin/zsh", "inputMethod": 1,
                             "source": "", "CheckedForUserDefaultShell": true],
        "BundleIdentifier": "com.apple.RunShellScript", "Class Name": "RunShellScriptAction",
        "UUID": UUID().uuidString, "InputUUID": UUID().uuidString, "OutputUUID": UUID().uuidString,
        "isViewVisible": true, "location": "309.000000:253.000000"
    ]
    let metadata: [String: Any] = [
        "workflowTypeIdentifier": "com.apple.Automator.servicesMenu",
        "serviceInputTypeIdentifier": "com.apple.Automator.fileSystemObject.folder",
        "serviceOutputTypeIdentifier": "com.apple.Automator.nothing",
        "serviceApplicationBundleID": "com.apple.finder", "serviceApplicationPath": "/System/Library/CoreServices/Finder.app",
        "serviceProcessesInput": false
    ]
    let workflow: [String: Any] = [
        "AMApplicationBuild": "523", "AMApplicationVersion": "2.10", "AMDocumentVersion": "2",
        "actions": [["action": action]], "connectors": [String: Any](), "workflowMetaData": metadata
    ]
    let service: [String: Any] = [
        "NSMenuItem": ["default": title], "NSMessage": "runWorkflowAsService",
        "NSSendFileTypes": ["public.folder"], "NSSendTypes": ["NSFilenamesPboardType"],
        "NSRequiredContext": ["NSApplicationIdentifier": "com.apple.finder"]
    ]
    try fm.createDirectory(at: contents, withIntermediateDirectories: true)
    try plist(["NSServices": [service], "CFBundleIdentifier": "local.vaultlock.\(verb)"],
              contents.appendingPathComponent("Info.plist"))
    try plist(workflow, contents.appendingPathComponent("document.wflow"))
    print(bundle.path)
}
