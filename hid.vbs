' hid.vbs - runs launcher.cmd fully hidden (no window at all)
Set sh = CreateObject("WScript.Shell")
base = CreateObject("Scripting.FileSystemObject").GetParentFolderName(WScript.ScriptFullName)
sh.CurrentDirectory = base
sh.Run "cmd /c """ & base & "\launcher.cmd""", 0, False
