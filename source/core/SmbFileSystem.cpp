//---------------------------------------------------------------------------
#include <CorePCH.h>
#pragma hdrstop

#include "SmbFileSystem.h"

#include "SessionData.h"
#include "Terminal.h"
#include "Exceptions.h"
#include "FileBuffer.h"

#include <winnetwk.h>
#include <lm.h>
//---------------------------------------------------------------------------
#pragma comment(lib, "mpr.lib")
#pragma comment(lib, "netapi32.lib")
//---------------------------------------------------------------------------
#define FILE_OPERATION_LOOP_TERMINAL FTerminal
//---------------------------------------------------------------------------
static const DWORD SmbTransferBlockSize = 256 * 1024;
static const wchar_t * SmbIpcShare = L"IPC$";
//---------------------------------------------------------------------------
TSmbFileSystem::TSmbFileSystem(TTerminal * ATerminal) :
  TCustomFileSystem(ATerminal),
  FActive(false),
  FConnectionAdded(false)
{
  FFileSystemInfo.ProtocolBaseName = L"SMB";
  FFileSystemInfo.ProtocolName = FFileSystemInfo.ProtocolBaseName;
  FFileSystemInfo.RemoteSystem = L"Windows SMB client";
}
//---------------------------------------------------------------------------
__fastcall TSmbFileSystem::~TSmbFileSystem()
{
  if (FConnectionAdded)
  {
    try
    {
      Disconnect();
    }
    catch (...)
    {
      // swallow
    }
  }
}
//---------------------------------------------------------------------------
void TSmbFileSystem::ThrowError(const UnicodeString & Message, int Error)
{
  throw EOSExtException(Message, Error);
}
//---------------------------------------------------------------------------
void TSmbFileSystem::ThrowLastError(const UnicodeString & Message)
{
  ThrowError(Message, GetLastError());
}
//---------------------------------------------------------------------------
void TSmbFileSystem::Connect(const UnicodeString & UserName, const UnicodeString & Password)
{
  UnicodeString IpcPath = FServerUnc + L"\\" + SmbIpcShare;

  NETRESOURCEW NetResource;
  memset(&NetResource, 0, sizeof(NetResource));
  NetResource.dwType = RESOURCETYPE_ANY;
  NetResource.lpRemoteName = IpcPath.c_str();

  // Empty user name = use credentials of the current Windows logon session
  // (or credentials stored in Windows Credential Manager)
  const wchar_t * AUserName = UserName.IsEmpty() ? NULL : UserName.c_str();
  const wchar_t * APassword = UserName.IsEmpty() ? NULL : Password.c_str();

  FTerminal->LogEvent(FORMAT(L"Connecting to %s as %s", (IpcPath, UserName.IsEmpty() ? UnicodeString(L"<current Windows user>") : UserName)));

  DWORD Result = WNetAddConnection2W(&NetResource, APassword, AUserName, CONNECT_TEMPORARY);
  switch (Result)
  {
    case NO_ERROR:
      FConnectionAdded = true;
      FTerminal->LogEvent(L"SMB connection established.");
      break;

    case ERROR_ALREADY_ASSIGNED:
    case ERROR_DEVICE_ALREADY_REMEMBERED:
      FTerminal->LogEvent(L"SMB connection to the server already exists, reusing it.");
      break;

    case ERROR_SESSION_CREDENTIAL_CONFLICT:
      // Windows allows only one set of credentials per server per logon session.
      // Try to go on with the existing connection.
      FTerminal->LogEvent(
        L"Warning: There is already a connection to this server with different credentials. "
        L"Windows allows only one set of credentials per server, the existing connection will be used. "
        L"Disconnect it (e.g. \"net use \\\\server\\share /delete\") to use other credentials.");
      break;

    default:
      ThrowError(FMTLOAD(CONNECTION_FAILED, (FHostName)), Result);
  }
}
//---------------------------------------------------------------------------
void TSmbFileSystem::Disconnect()
{
  if (FConnectionAdded)
  {
    FConnectionAdded = false;
    UnicodeString IpcPath = FServerUnc + L"\\" + SmbIpcShare;
    DWORD Result = WNetCancelConnection2W(IpcPath.c_str(), 0, FALSE);
    if (Result != NO_ERROR)
    {
      FTerminal->LogEvent(FORMAT(L"Cannot cancel SMB connection: %s", (SysErrorMessageForError(Result))));
    }
  }
}
//---------------------------------------------------------------------------
void __fastcall TSmbFileSystem::Open()
{
  TSessionData * Data = FTerminal->SessionData;

  FCurrentDirectory = L"";
  FCachedDirectoryChange = L"";

  FTerminal->Information(LoadStr(STATUS_CONNECT));

  FSessionInfo.LoginTime = Now();
  FSessionInfo.ProtocolBaseName = FFileSystemInfo.ProtocolBaseName;
  FSessionInfo.ProtocolName = FFileSystemInfo.ProtocolName;
  FSessionInfo.SecurityProtocolName = L"Negotiated by Windows (SMB 2/3)";

  FHostName = Data->HostNameExpanded;
  // Allow user to enter \\server
  while (!FHostName.IsEmpty() && ((FHostName[1] == L'\\') || (FHostName[1] == L'/')))
  {
    FHostName.Delete(1, 1);
  }
  FServerUnc = L"\\\\" + FHostName;

  if (Data->PortNumber != SmbPortNumber)
  {
    FTerminal->LogEvent(FORMAT(
      L"Warning: Port %d was requested, but the Windows SMB client always uses port %d.",
      (Data->PortNumber, SmbPortNumber)));
  }

  FUserName = Data->UserNameExpanded;
  UnicodeString Password = Data->Password;
  if (!FUserName.IsEmpty() && Password.IsEmpty() && !Data->FingerprintScan)
  {
    if (!FTerminal->PromptUser(Data, pkPassword, LoadStr(PASSWORD_TITLE), L"",
          LoadStr(PASSWORD_PROMPT), false, 0, Password))
    {
      FTerminal->FatalError(NULL, LoadStr(CREDENTIALS_NOT_SPECIFIED));
    }
  }

  FActive = false;
  try
  {
    Connect(FUserName, Password);

    UnicodeString Path = Data->RemoteDirectory;
    if (Path.IsEmpty() || IsUnixRootPath(Path))
    {
      Path = ROOTDIRECTORY;
    }
    else
    {
      // Accept "share/dir" and "\share\dir" too
      Path = ReplaceStr(Path, L"\\", L"/");
      if (Path[1] != L'/')
      {
        Path = L"/" + Path;
      }
      Path = UnixExcludeTrailingBackslash(Path);
    }
    TryOpenDirectory(Path);
    FCurrentDirectory = Path;
  }
  catch (Exception & E)
  {
    Disconnect();
    FTerminal->Closed();
    FTerminal->FatalError(&E, LoadStr(CONNECTION_FAILED));
  }
  FActive = true;
}
//---------------------------------------------------------------------------
void __fastcall TSmbFileSystem::Close()
{
  DebugAssert(FActive);
  Disconnect();
  FTerminal->Closed();
  FActive = false;
}
//---------------------------------------------------------------------------
bool __fastcall TSmbFileSystem::GetActive()
{
  return FActive;
}
//---------------------------------------------------------------------------
void __fastcall TSmbFileSystem::CollectUsage()
{
  FTerminal->Configuration->Usage->Inc(L"OpenedSessionsSMB");
}
//---------------------------------------------------------------------------
const TSessionInfo & __fastcall TSmbFileSystem::GetSessionInfo()
{
  return FSessionInfo;
}
//---------------------------------------------------------------------------
const TFileSystemInfo & __fastcall TSmbFileSystem::GetFileSystemInfo(bool /*Retrieve*/)
{
  return FFileSystemInfo;
}
//---------------------------------------------------------------------------
bool __fastcall TSmbFileSystem::TemporaryTransferFile(const UnicodeString & /*FileName*/)
{
  return false;
}
//---------------------------------------------------------------------------
bool __fastcall TSmbFileSystem::GetStoredCredentialsTried()
{
  return !FTerminal->SessionData->Password.IsEmpty();
}
//---------------------------------------------------------------------------
UnicodeString __fastcall TSmbFileSystem::GetUserName()
{
  return FUserName;
}
//---------------------------------------------------------------------------
void __fastcall TSmbFileSystem::Idle()
{
  // noop - the Windows redirector keeps the connection alive
}
//---------------------------------------------------------------------------
UnicodeString __fastcall TSmbFileSystem::AbsolutePath(UnicodeString Path, bool /*Local*/)
{
  if (UnixIsAbsolutePath(Path))
  {
    return Path;
  }
  else
  {
    return ::AbsolutePath(FCurrentDirectory, Path);
  }
}
//---------------------------------------------------------------------------
UnicodeString TSmbFileSystem::ToUnc(const UnicodeString & APath)
{
  UnicodeString Path = UnixExcludeTrailingBackslash(AbsolutePath(APath, false));
  UnicodeString Result = FServerUnc;
  if (!IsUnixRootPath(Path))
  {
    UnicodeString Relative = Path;
    while (!Relative.IsEmpty() && (Relative[1] == L'/'))
    {
      Relative.Delete(1, 1);
    }
    Result += L"\\" + ReplaceStr(Relative, L"/", L"\\");
  }
  return Result;
}
//---------------------------------------------------------------------------
bool TSmbFileSystem::IsShareListPath(const UnicodeString & APath)
{
  return IsUnixRootPath(UnixExcludeTrailingBackslash(AbsolutePath(APath, false)));
}
//---------------------------------------------------------------------------
bool __fastcall TSmbFileSystem::IsCapable(int Capability) const
{
  DebugAssert(FTerminal);
  switch (Capability)
  {
    case fcResolveSymlink:
    case fcRemoteCopy:
    case fcRename:
    case fcRemoteMove:
    case fcMoveToQueue:
    case fcSkipTransfer:
    case fcCheckingSpaceAvailable:
    case fcPreservingTimestampUpload:
    case fcMoveOverExistingFile:
      return true;

    case fcParallelTransfers:
    case fcLoadingAdditionalProperties:
    case fcAclChangingFiles:
    case fcTags:
    case fcUserGroupListing:
    case fcModeChanging:
    case fcModeChangingUpload:
    case fcGroupChanging:
    case fcOwnerChanging:
    case fcAnyCommand:
    case fcShellAnyCommand:
    case fcHardLink:
    case fcSymbolicLink:
    case fcTextMode:
    case fcNativeTextMode:
    case fcNewerOnlyUpload:
    case fcTimestampChanging:
    case fcIgnorePermErrors:
    case fcCalculatingChecksum:
    case fcSecondaryShell:
    case fcGroupOwnerChangingByID:
    case fcRemoveCtrlZUpload:
    case fcRemoveBOMUpload:
    case fcPreservingTimestampDirs:
    case fcResumeSupport:
    case fcChangePassword:
    case fcLocking:
    case fcTransferOut:
    case fcTransferIn:
    case fcParallelFileTransfers:
      return false;

    default:
      DebugFail();
      return false;
  }
}
//---------------------------------------------------------------------------
UnicodeString __fastcall TSmbFileSystem::GetCurrentDirectory()
{
  return FCurrentDirectory;
}
//---------------------------------------------------------------------------
void __fastcall TSmbFileSystem::DoStartup()
{
  FTerminal->SaveCapabilities(FFileSystemInfo);
  FTerminal->SetExceptionOnFail(true);
  ReadCurrentDirectory();
  FTerminal->SetExceptionOnFail(false);
}
//---------------------------------------------------------------------------
void __fastcall TSmbFileSystem::LookupUsersGroups()
{
  DebugFail();
}
//---------------------------------------------------------------------------
void __fastcall TSmbFileSystem::ReadCurrentDirectory()
{
  if (FCachedDirectoryChange.IsEmpty())
  {
    FCurrentDirectory = FCurrentDirectory.IsEmpty() ? UnicodeString(ROOTDIRECTORY) : FCurrentDirectory;
  }
  else
  {
    FCurrentDirectory = FCachedDirectoryChange;
    FCachedDirectoryChange = L"";
  }
}
//---------------------------------------------------------------------------
void __fastcall TSmbFileSystem::HomeDirectory()
{
  ChangeDirectory(ROOTDIRECTORY);
}
//---------------------------------------------------------------------------
void __fastcall TSmbFileSystem::AnnounceFileListOperation()
{
  // noop
}
//---------------------------------------------------------------------------
void TSmbFileSystem::TryOpenDirectory(const UnicodeString & Directory)
{
  FTerminal->LogEvent(FORMAT(L"Trying to open directory \"%s\".", (Directory)));
  if (!IsShareListPath(Directory))
  {
    UnicodeString Unc = IncludeTrailingBackslash(ToUnc(Directory));
    DWORD Attrs = GetFileAttributesW(ApiPath(Unc).c_str());
    if (Attrs == INVALID_FILE_ATTRIBUTES)
    {
      ThrowLastError(FMTLOAD(FILE_NOT_EXISTS, (Directory)));
    }
    if (FLAGCLEAR(Attrs, FILE_ATTRIBUTE_DIRECTORY))
    {
      throw Exception(FMTLOAD(FILE_NOT_EXISTS, (Directory)));
    }
  }
}
//---------------------------------------------------------------------------
void __fastcall TSmbFileSystem::ChangeDirectory(const UnicodeString ADirectory)
{
  UnicodeString Path = UnixExcludeTrailingBackslash(AbsolutePath(ADirectory, false));
  if (Path.IsEmpty())
  {
    Path = ROOTDIRECTORY;
  }
  TryOpenDirectory(Path);
  FCachedDirectoryChange = Path;
}
//---------------------------------------------------------------------------
void __fastcall TSmbFileSystem::CachedChangeDirectory(const UnicodeString Directory)
{
  FCachedDirectoryChange = UnixExcludeTrailingBackslash(Directory);
}
//---------------------------------------------------------------------------
TRemoteFile * TSmbFileSystem::CreateRemoteFile(const WIN32_FIND_DATAW & FindData)
{
  std::unique_ptr<TRemoteFile> File(new TRemoteFile(NULL));
  File->Terminal = FTerminal;
  File->FileName = FindData.cFileName;
  bool Directory = FLAGSET(FindData.dwFileAttributes, FILE_ATTRIBUTE_DIRECTORY);
  File->Type = Directory ? FILETYPE_DIRECTORY : FILETYPE_DEFAULT;
  File->Size =
    Directory ? 0 :
      ((static_cast<__int64>(FindData.nFileSizeHigh) << 32) | FindData.nFileSizeLow);
  File->Modification = FileTimeToDateTime(FindData.ftLastWriteTime);
  File->ModificationFmt = mfFull;
  File->LastAccess = FileTimeToDateTime(FindData.ftLastAccessTime);
  File->IsHidden = FLAGSET(FindData.dwFileAttributes, FILE_ATTRIBUTE_HIDDEN);
  return File.release();
}
//---------------------------------------------------------------------------
void TSmbFileSystem::ReadShares(TRemoteFileList * FileList)
{
  FTerminal->LogEvent(FORMAT(L"Listing shares of %s", (FServerUnc)));
  PSHARE_INFO_1 Buffer = NULL;
  DWORD EntriesRead = 0;
  DWORD TotalEntries = 0;
  DWORD ResumeHandle = 0;
  NET_API_STATUS Status;
  do
  {
    Status =
      NetShareEnum(
        FServerUnc.c_str(), 1, reinterpret_cast<LPBYTE *>(&Buffer), MAX_PREFERRED_LENGTH,
        &EntriesRead, &TotalEntries, &ResumeHandle);
    if ((Status != NERR_Success) && (Status != ERROR_MORE_DATA))
    {
      ThrowError(FMTLOAD(LIST_DIR_ERROR, (ROOTDIRECTORY)), Status);
    }
    try
    {
      for (DWORD Index = 0; Index < EntriesRead; Index++)
      {
        const SHARE_INFO_1 & Share = Buffer[Index];
        if ((Share.shi1_type & STYPE_MASK) == STYPE_DISKTREE)
        {
          std::unique_ptr<TRemoteFile> File(new TRemoteFile(NULL));
          File->Terminal = FTerminal;
          File->FileName = Share.shi1_netname;
          File->Type = FILETYPE_DIRECTORY;
          File->ModificationFmt = mfNone;
          // Administrative shares (C$, ADMIN$)
          File->IsHidden = FLAGSET(Share.shi1_type, STYPE_SPECIAL);
          if (FTerminal->IsValidFile(File.get()))
          {
            FileList->AddFile(File.release());
          }
        }
      }
    }
    __finally
    {
      NetApiBufferFree(Buffer);
      Buffer = NULL;
    }
  }
  while (Status == ERROR_MORE_DATA);
}
//---------------------------------------------------------------------------
void TSmbFileSystem::ReadDirectoryInternal(const UnicodeString & APath, TRemoteFileList * FileList)
{
  UnicodeString Path = UnixExcludeTrailingBackslash(AbsolutePath(APath, false));
  if (IsShareListPath(Path))
  {
    ReadShares(FileList);
  }
  else
  {
    UnicodeString Mask = IncludeTrailingBackslash(ToUnc(Path)) + L"*";
    WIN32_FIND_DATAW FindData;
    HANDLE Find =
      FindFirstFileExW(
        ApiPath(Mask).c_str(), FindExInfoBasic, &FindData, FindExSearchNameMatch, NULL, FIND_FIRST_EX_LARGE_FETCH);
    if (Find == INVALID_HANDLE_VALUE)
    {
      DWORD Error = GetLastError();
      if (Error != ERROR_FILE_NOT_FOUND)
      {
        ThrowError(FMTLOAD(LIST_DIR_ERROR, (Path)), Error);
      }
    }
    else
    {
      try
      {
        do
        {
          UnicodeString Name = FindData.cFileName;
          if ((Name != THISDIRECTORY) && (Name != PARENTDIRECTORY))
          {
            std::unique_ptr<TRemoteFile> File(CreateRemoteFile(FindData));
            if (FTerminal->IsValidFile(File.get()))
            {
              FileList->AddFile(File.release());
            }
          }
        }
        while (FindNextFileW(Find, &FindData));

        DWORD Error = GetLastError();
        if (Error != ERROR_NO_MORE_FILES)
        {
          ThrowError(FMTLOAD(LIST_DIR_ERROR, (Path)), Error);
        }
      }
      __finally
      {
        FindClose(Find);
      }
    }
    FileList->AddFile(new TRemoteParentDirectory(FTerminal));
  }
}
//---------------------------------------------------------------------------
void __fastcall TSmbFileSystem::ReadDirectory(TRemoteFileList * FileList)
{
  TOperationVisualizer Visualizer(FTerminal->UseBusyCursor);
  ReadDirectoryInternal(FileList->Directory, FileList);
}
//---------------------------------------------------------------------------
void __fastcall TSmbFileSystem::ReadSymlink(TRemoteFile * /*SymlinkFile*/,
  TRemoteFile *& /*File*/)
{
  // we never set SymLink flag, so we should never get here
  DebugFail();
}
//---------------------------------------------------------------------------
bool TSmbFileSystem::DoReadFile(const UnicodeString & AFileName, TRemoteFile *& File)
{
  File = NULL;
  UnicodeString FileName = UnixExcludeTrailingBackslash(AbsolutePath(AFileName, false));
  if (IsShareListPath(FileName))
  {
    return false;
  }

  UnicodeString Unc = ToUnc(FileName);
  // Share roots ("\\server\share") cannot be found by FindFirstFile
  if (IsShareListPath(UnixExtractFileDir(FileName)))
  {
    DWORD Attrs = GetFileAttributesW(ApiPath(IncludeTrailingBackslash(Unc)).c_str());
    if (Attrs == INVALID_FILE_ATTRIBUTES)
    {
      return false;
    }
    std::unique_ptr<TRemoteFile> AFile(new TRemoteFile(NULL));
    AFile->Terminal = FTerminal;
    AFile->FileName = UnixExtractFileName(FileName);
    AFile->Type = FILETYPE_DIRECTORY;
    AFile->ModificationFmt = mfNone;
    File = AFile.release();
    return true;
  }

  WIN32_FIND_DATAW FindData;
  HANDLE Find = FindFirstFileW(ApiPath(Unc).c_str(), &FindData);
  if (Find == INVALID_HANDLE_VALUE)
  {
    DWORD Error = GetLastError();
    if ((Error == ERROR_FILE_NOT_FOUND) || (Error == ERROR_PATH_NOT_FOUND) || (Error == ERROR_BAD_NETPATH))
    {
      return false;
    }
    ThrowError(FMTLOAD(FILE_NOT_EXISTS, (FileName)), Error);
  }
  FindClose(Find);
  File = CreateRemoteFile(FindData);
  return true;
}
//---------------------------------------------------------------------------
void __fastcall TSmbFileSystem::ReadFile(const UnicodeString FileName,
  TRemoteFile *& File)
{
  TOperationVisualizer Visualizer(FTerminal->UseBusyCursor);
  if (!DoReadFile(FileName, File))
  {
    throw Exception(FMTLOAD(FILE_NOT_EXISTS, (FileName)));
  }
}
//---------------------------------------------------------------------------
void __fastcall TSmbFileSystem::DeleteFile(const UnicodeString AFileName,
  const TRemoteFile * File, int Params, TRmSessionAction & Action)
{
  UnicodeString FileName = AbsolutePath(AFileName, false);
  if (IsShareListPath(UnixExtractFileDir(UnixExcludeTrailingBackslash(FileName))))
  {
    // Cannot delete a share
    NotSupported();
  }

  bool Dir = FTerminal->DeleteContentsIfDirectory(FileName, File, Params, Action);

  UnicodeString Path = ApiPath(ToUnc(FileName));
  BOOL Result;
  if (Dir)
  {
    Result = RemoveDirectoryW(Path.c_str());
  }
  else
  {
    Result = ::DeleteFileW(Path.c_str());
    if (!Result && (GetLastError() == ERROR_ACCESS_DENIED))
    {
      // Possibly read-only file
      DWORD Attrs = GetFileAttributesW(Path.c_str());
      if ((Attrs != INVALID_FILE_ATTRIBUTES) && FLAGSET(Attrs, FILE_ATTRIBUTE_READONLY))
      {
        FTerminal->LogEvent(FORMAT(L"Clearing read-only attribute of \"%s\" to delete it.", (FileName)));
        SetFileAttributesW(Path.c_str(), Attrs & ~FILE_ATTRIBUTE_READONLY);
        Result = ::DeleteFileW(Path.c_str());
      }
      else
      {
        SetLastError(ERROR_ACCESS_DENIED);
      }
    }
  }

  if (!Result)
  {
    ThrowLastError(FMTLOAD(DELETE_FILE_ERROR, (FileName)));
  }
}
//---------------------------------------------------------------------------
void __fastcall TSmbFileSystem::RenameFile(
  const UnicodeString & AFileName, const TRemoteFile * /*File*/, const UnicodeString & ANewName, bool Overwrite)
{
  UnicodeString FileName = AbsolutePath(AFileName, false);
  UnicodeString NewName = AbsolutePath(ANewName, false);
  DWORD Flags = Overwrite ? MOVEFILE_REPLACE_EXISTING : 0;
  if (!MoveFileExW(ApiPath(ToUnc(FileName)).c_str(), ApiPath(ToUnc(NewName)).c_str(), Flags))
  {
    ThrowLastError(FMTLOAD(RENAME_FILE_ERROR, (FileName, NewName)));
  }
}
//---------------------------------------------------------------------------
void __fastcall TSmbFileSystem::CopyFile(
  const UnicodeString & AFileName, const TRemoteFile * File, const UnicodeString & ANewName, bool Overwrite)
{
  if (DebugAlwaysTrue(File != NULL) && File->IsDirectory)
  {
    throw Exception(LoadStr(DUPLICATE_FOLDER_NOT_SUPPORTED));
  }

  UnicodeString FileName = AbsolutePath(AFileName, false);
  UnicodeString NewName = AbsolutePath(ANewName, false);
  // On SMB 2+ Windows uses server-side copy (FSCTL_SRV_COPYCHUNK), so data does not go through the client.
  if (!::CopyFileW(ApiPath(ToUnc(FileName)).c_str(), ApiPath(ToUnc(NewName)).c_str(), !Overwrite))
  {
    ThrowLastError(FMTLOAD(COPY_FILE_ERROR, (FileName, NewName)));
  }
}
//---------------------------------------------------------------------------
void __fastcall TSmbFileSystem::CreateDirectory(const UnicodeString & ADirName, bool /*Encrypt*/)
{
  TOperationVisualizer Visualizer(FTerminal->UseBusyCursor);
  UnicodeString DirName = UnixExcludeTrailingBackslash(AbsolutePath(ADirName, false));
  if (IsShareListPath(UnixExtractFileDir(DirName)))
  {
    // Cannot create a share
    throw Exception(FMTLOAD(CREATE_DIR_ERROR, (DirName)));
  }
  if (!::CreateDirectoryW(ApiPath(ToUnc(DirName)).c_str(), NULL))
  {
    ThrowLastError(FMTLOAD(CREATE_DIR_ERROR, (DirName)));
  }
}
//---------------------------------------------------------------------------
void __fastcall TSmbFileSystem::CreateLink(const UnicodeString FileName,
  const UnicodeString PointTo, bool /*Symbolic*/)
{
  DebugUsedParam2(FileName, PointTo);
  DebugFail();
}
//---------------------------------------------------------------------------
void __fastcall TSmbFileSystem::ChangeFileProperties(const UnicodeString FileName,
  const TRemoteFile * /*File*/, const TRemoteProperties * /*Properties*/,
  TChmodSessionAction & /*Action*/)
{
  DebugUsedParam(FileName);
  DebugFail();
}
//---------------------------------------------------------------------------
bool __fastcall TSmbFileSystem::LoadFilesProperties(TStrings * /*FileList*/)
{
  DebugFail();
  return false;
}
//---------------------------------------------------------------------------
void __fastcall TSmbFileSystem::CalculateFilesChecksum(
  const UnicodeString & DebugUsedArg(Alg), TStrings * DebugUsedArg(FileList), TCalculatedChecksumEvent,
  TFileOperationProgressType *, bool DebugUsedArg(FirstLevel))
{
  DebugFail();
}
//---------------------------------------------------------------------------
void __fastcall TSmbFileSystem::CustomCommandOnFile(const UnicodeString FileName,
  const TRemoteFile * /*File*/, UnicodeString Command, int /*Params*/, TCaptureOutputEvent /*OutputEvent*/)
{
  DebugUsedParam2(FileName, Command);
  DebugFail();
}
//---------------------------------------------------------------------------
void __fastcall TSmbFileSystem::AnyCommand(const UnicodeString Command,
  TCaptureOutputEvent /*OutputEvent*/)
{
  DebugUsedParam(Command);
  DebugFail();
}
//---------------------------------------------------------------------------
TStrings * __fastcall TSmbFileSystem::GetFixedPaths()
{
  return NULL;
}
//---------------------------------------------------------------------------
void __fastcall TSmbFileSystem::SpaceAvailable(const UnicodeString Path,
  TSpaceAvailable & ASpaceAvailable)
{
  if (IsShareListPath(Path))
  {
    NotSupported();
  }
  ULARGE_INTEGER FreeBytesAvailableToCaller;
  ULARGE_INTEGER TotalNumberOfBytes;
  ULARGE_INTEGER TotalNumberOfFreeBytes;
  UnicodeString Unc = IncludeTrailingBackslash(ToUnc(Path));
  if (!GetDiskFreeSpaceExW(
        ApiPath(Unc).c_str(), &FreeBytesAvailableToCaller, &TotalNumberOfBytes, &TotalNumberOfFreeBytes))
  {
    ThrowLastError(FMTLOAD(LIST_DIR_ERROR, (Path)));
  }
  ASpaceAvailable.BytesOnDevice = TotalNumberOfBytes.QuadPart;
  ASpaceAvailable.UnusedBytesOnDevice = TotalNumberOfFreeBytes.QuadPart;
  ASpaceAvailable.BytesAvailableToUser = TotalNumberOfBytes.QuadPart;
  ASpaceAvailable.UnusedBytesAvailableToUser = FreeBytesAvailableToCaller.QuadPart;
}
//---------------------------------------------------------------------------
void __fastcall TSmbFileSystem::CopyToRemote(
  TStrings * FilesToCopy, const UnicodeString TargetDir, const TCopyParamType * CopyParam,
  int Params, TFileOperationProgressType * OperationProgress, TOnceDoneOperation & OnceDoneOperation)
{
  Params &= ~cpAppend;
  FTerminal->DoCopyToRemote(FilesToCopy, TargetDir, CopyParam, Params, OperationProgress, tfPreCreateDir, OnceDoneOperation);
}
//---------------------------------------------------------------------------
void __fastcall TSmbFileSystem::CopyToLocal(
  TStrings * FilesToCopy, const UnicodeString TargetDir, const TCopyParamType * CopyParam,
  int Params, TFileOperationProgressType * OperationProgress, TOnceDoneOperation & OnceDoneOperation)
{
  Params &= ~cpAppend;
  FTerminal->DoCopyToLocal(FilesToCopy, TargetDir, CopyParam, Params, OperationProgress, tfNone, OnceDoneOperation);
}
//---------------------------------------------------------------------------
void TSmbFileSystem::ConfirmOverwrite(
  const UnicodeString & SourceFullFileName, UnicodeString & TargetFileName,
  TFileOperationProgressType * OperationProgress, const TOverwriteFileParams * FileParams,
  const TCopyParamType * CopyParam, int Params)
{
  int Answers = qaYes | qaNo | qaCancel | qaYesToAll | qaNoToAll;
  std::vector<TQueryButtonAlias> Aliases;
  Aliases.push_back(TQueryButtonAlias::CreateYesToAllGrouppedWithYes());
  Aliases.push_back(TQueryButtonAlias::CreateNoToAllGrouppedWithNo());

  TQueryParams QueryParams(qpNeverAskAgainCheck);
  QueryParams.Aliases = &Aliases[0];
  QueryParams.AliasesCount = SizeToIntChecked(Aliases.size());

  unsigned int Answer;

  {
    TSuspendFileOperationProgress Suspend(OperationProgress);
    Answer =
      FTerminal->ConfirmFileOverwrite(
        SourceFullFileName, TargetFileName, FileParams, Answers, &QueryParams,
        ReverseOperationSide(OperationProgress->Side),
        CopyParam, Params, OperationProgress);
  }

  switch (Answer)
  {
    case qaYes:
      // noop
      break;

    case qaNo:
      throw ESkipFile();

    default:
      DebugFail();
    case qaCancel:
      OperationProgress->SetCancelAtLeast(csCancel);
      Abort();
      break;
  }
}
//---------------------------------------------------------------------------
void TSmbFileSystem::CopyStream(
  HANDLE SourceHandle, HANDLE DestHandle, const UnicodeString & FileName,
  TFileOperationProgressType * OperationProgress)
{
  std::vector<char> Buffer(SmbTransferBlockSize);
  while (true)
  {
    if (OperationProgress->Cancel != csContinue)
    {
      if (OperationProgress->ClearCancelFile())
      {
        throw ESkipFile();
      }
      else
      {
        Abort();
      }
    }

    DWORD Read = 0;
    if (!::ReadFile(SourceHandle, &Buffer[0], SmbTransferBlockSize, &Read, NULL))
    {
      ThrowLastError(FMTLOAD(READ_ERROR, (FileName)));
    }
    if (Read == 0)
    {
      break;
    }

    DWORD Written = 0;
    if (!::WriteFile(DestHandle, &Buffer[0], Read, &Written, NULL) || (Written != Read))
    {
      ThrowLastError(FMTLOAD(WRITE_ERROR, (FileName)));
    }

    OperationProgress->ThrottleToCPSLimit(Read);
    OperationProgress->AddTransferred(Read);
  }
}
//---------------------------------------------------------------------------
void __fastcall TSmbFileSystem::Source(
  TLocalFileHandle & Handle, const UnicodeString & TargetDir, UnicodeString & DestFileName,
  const TCopyParamType * CopyParam, int Params,
  TFileOperationProgressType * OperationProgress, unsigned int /*Flags*/,
  TUploadSessionAction & Action, bool & /*ChildError*/)
{
  UnicodeString DestFullName = TargetDir + DestFileName;
  if (IsShareListPath(TargetDir))
  {
    throw Exception(FMTLOAD(CREATE_FILE_ERROR, (DestFullName)));
  }

  TRemoteFile * RemoteFile = NULL;
  if (DoReadFile(DestFullName, RemoteFile))
  {
    TOverwriteFileParams FileParams;
    FileParams.SourceSize = Handle.Size;
    FileParams.SourceTimestamp = Handle.Modification;
    FileParams.DestSize = RemoteFile->Size;
    FileParams.DestTimestamp = RemoteFile->Modification;
    FileParams.DestPrecision = RemoteFile->ModificationFmt;
    delete RemoteFile;

    ConfirmOverwrite(Handle.FileName, DestFileName, OperationProgress, &FileParams, CopyParam, Params);
  }

  DestFullName = TargetDir + DestFileName;
  Action.Destination(DestFullName);

  UnicodeString DestUnc = ApiPath(ToUnc(DestFullName));

  FILE_OPERATION_LOOP_BEGIN
  {
    // Restart from the beginning on retry
    LARGE_INTEGER Zero;
    Zero.QuadPart = 0;
    SetFilePointerEx(Handle.Handle, Zero, NULL, FILE_BEGIN);
    if (OperationProgress->TransferredSize > 0)
    {
      OperationProgress->AddTransferred(-OperationProgress->TransferredSize);
    }

    HANDLE RemoteHandle =
      CreateFileW(
        DestUnc.c_str(), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    if (RemoteHandle == INVALID_HANDLE_VALUE)
    {
      ThrowLastError(FMTLOAD(CREATE_FILE_ERROR, (DestFullName)));
    }

    try
    {
      CopyStream(Handle.Handle, RemoteHandle, Handle.FileName, OperationProgress);

      if (CopyParam->PreserveTime)
      {
        FILETIME WrTime = DateTimeToFileTime(Handle.Modification, FTerminal->SessionData->DSTMode);
        FTerminal->LogEvent(FORMAT(L"Preserving timestamp [%s]", (StandardTimestamp(Handle.Modification))));
        if (!SetFileTime(RemoteHandle, NULL, NULL, &WrTime))
        {
          FTerminal->LogEvent(FORMAT(L"Cannot preserve timestamp: %s", (LastSysErrorMessage())));
        }
      }
    }
    __finally
    {
      CloseHandle(RemoteHandle);
    }
  }
  FILE_OPERATION_LOOP_END_EX(FMTLOAD(TRANSFER_ERROR, (Handle.FileName)), folAllowSkip);
}
//---------------------------------------------------------------------------
void __fastcall TSmbFileSystem::Sink(
  const UnicodeString & FileName, const TRemoteFile * File,
  const UnicodeString & TargetDir, UnicodeString & DestFileName, int Attrs,
  const TCopyParamType * CopyParam, int Params, TFileOperationProgressType * OperationProgress,
  unsigned int /*Flags*/, TDownloadSessionAction & Action)
{
  UnicodeString DestFullName = TargetDir + DestFileName;
  if (FileExists(ApiPath(DestFullName)))
  {
    __int64 Size;
    __int64 MTime;
    FTerminal->OpenLocalFile(DestFullName, GENERIC_READ, NULL, NULL, NULL, &MTime, NULL, &Size);
    TOverwriteFileParams FileParams;

    FileParams.SourceSize = File->Size;
    FileParams.SourceTimestamp = File->Modification;
    FileParams.SourcePrecision = File->ModificationFmt;
    FileParams.DestSize = Size;
    FileParams.DestTimestamp = UnixToDateTime(MTime, FTerminal->SessionData->DSTMode);

    ConfirmOverwrite(FileName, DestFileName, OperationProgress, &FileParams, CopyParam, Params);
  }

  UnicodeString SourceUnc = ApiPath(ToUnc(FileName));

  UnicodeString ExpandedDestFullName = ExpandUNCFileName(DestFullName);
  Action.Destination(ExpandedDestFullName);

  FILE_OPERATION_LOOP_BEGIN
  {
    if (OperationProgress->TransferredSize > 0)
    {
      OperationProgress->AddTransferred(-OperationProgress->TransferredSize);
    }

    HANDLE RemoteHandle =
      CreateFileW(
        SourceUnc.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    if (RemoteHandle == INVALID_HANDLE_VALUE)
    {
      ThrowLastError(FMTLOAD(FILE_NOT_EXISTS, (FileName)));
    }

    try
    {
      HANDLE LocalHandle;
      if (!FTerminal->CreateLocalFile(DestFullName, OperationProgress, &LocalHandle, FLAGSET(Params, cpNoConfirmation)))
      {
        throw ESkipFile();
      }

      bool DeleteLocalFile = true;
      try
      {
        CopyStream(RemoteHandle, LocalHandle, FileName, OperationProgress);

        DeleteLocalFile = false;

        if (CopyParam->PreserveTime)
        {
          FTerminal->UpdateTargetTime(
            LocalHandle, File->Modification, File->ModificationFmt, FTerminal->SessionData->DSTMode);
        }
      }
      __finally
      {
        CloseHandle(LocalHandle);

        if (DeleteLocalFile)
        {
          FTerminal->DoDeleteLocalFile(DestFullName);
        }
      }
    }
    __finally
    {
      CloseHandle(RemoteHandle);
    }
  }
  FILE_OPERATION_LOOP_END(FMTLOAD(TRANSFER_ERROR, (FileName)));

  FTerminal->UpdateTargetAttrs(DestFullName, File, CopyParam, Attrs);
}
//---------------------------------------------------------------------------
void __fastcall TSmbFileSystem::GetSupportedChecksumAlgs(TStrings * /*Algs*/)
{
  // NOOP
}
//---------------------------------------------------------------------------
void __fastcall TSmbFileSystem::LockFile(const UnicodeString & /*FileName*/, const TRemoteFile * /*File*/)
{
  DebugFail();
}
//---------------------------------------------------------------------------
void __fastcall TSmbFileSystem::UnlockFile(const UnicodeString & /*FileName*/, const TRemoteFile * /*File*/)
{
  DebugFail();
}
//---------------------------------------------------------------------------
void __fastcall TSmbFileSystem::UpdateFromMain(TCustomFileSystem * /*AMainFileSystem*/)
{
  // noop
}
//---------------------------------------------------------------------------
void __fastcall TSmbFileSystem::ClearCaches()
{
  // noop
}
//---------------------------------------------------------------------------
