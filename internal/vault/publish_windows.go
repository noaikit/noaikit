package vault

import (
	"errors"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

func unsupportedLink(_ *os.Root, _ string, err error) bool {
	return errors.Is(err, windows.ERROR_INVALID_FUNCTION)
}

func winError(err error) error {
	if status, ok := err.(windows.NTStatus); ok {
		return status.Errno()
	}
	return err
}

// Use a directory-relative FILE_RENAME_INFORMATION with ReplaceIfExists
// left false. Keep both operands anchored to the same verified parent.
func renameInDir(dir *os.File, from, to string) error {
	src, err := windows.NewNTUnicodeString(from)
	if err != nil {
		return err
	}
	dst, err := windows.UTF16FromString(to)
	if err != nil {
		return err
	}
	parent := windows.Handle(dir.Fd())
	attr := windows.OBJECT_ATTRIBUTES{RootDirectory: parent, ObjectName: src}
	attr.Length = uint32(unsafe.Sizeof(attr))
	var h windows.Handle
	var ios windows.IO_STATUS_BLOCK
	err = windows.NtCreateFile(&h, windows.DELETE|windows.SYNCHRONIZE, &attr, &ios, nil, 0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_OPEN,
		windows.FILE_NON_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0)
	if err != nil {
		return winError(err)
	}
	defer windows.CloseHandle(h)
	var info struct {
		ReplaceIfExists uint32
		RootDirectory   windows.Handle
		FileNameLength  uint32
		FileName        [256]uint16
	}
	if len(dst) > len(info.FileName) {
		return windows.ERROR_FILENAME_EXCED_RANGE
	}
	info.RootDirectory = parent
	info.FileNameLength = uint32((len(dst) - 1) * 2)
	copy(info.FileName[:], dst)
	err = winError(windows.NtSetInformationFile(h, &ios, (*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)), windows.FileRenameInformation))
	if errors.Is(err, windows.ERROR_INVALID_FUNCTION) {
		return errors.ErrUnsupported
	}
	return err
}

func filesystemSidecar(dir, name string) bool { return false }
