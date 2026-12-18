# SMB protocol support (fork addition)

This fork adds an **SMB** file protocol to WinSCP (`source/core/SmbFileSystem.cpp`).

## How it works
- Uses the built-in Windows SMB client: the session authenticates to `\\host\IPC$`
  with `WNetAddConnection2`, then all operations use Win32 file APIs on UNC paths.
  SMB 2/3, signing and encryption are negotiated by Windows.
- Remote path `/` lists the server's disk shares; `/share/dir/file` maps to `\\host\share\dir\file`.
- URL form: `smb://user@host/share/dir`. Default port 445 (other ports are ignored by Windows).
- Leave the user name empty to use your current Windows login / Credential Manager.
  Use `DOMAIN\user` for domain accounts.

## Supported
Browse, upload, download (with progress, cancel, retry), preserve timestamps on upload/download,
create folder, delete (recursive), rename/move, server-side copy of files, free space check.

## Not supported (yet)
Resume of interrupted transfers, permissions/ACL editing, symlinks, parallel transfers,
custom ports, .NET assembly / scripting `Protocol` enum.

## Known limits
- Windows allows only one set of credentials per server per logon session. If you are already
  connected to the server (e.g. a mapped drive) with another account, that connection is reused.
- Translated UI languages may not show the new "SMB" entry in the protocol list until
  their `Login.dfm` translations are updated.

## Building
Build as normal WinSCP (Embarcadero C++Builder). The new file is registered in `source/ScpCore.cbproj`;
it links `mpr.lib` and `netapi32.lib` via `#pragma comment(lib, ...)`.
