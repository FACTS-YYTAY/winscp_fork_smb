#include <CorePCH.h>

// Must be included before any Delphi header that does "using namespace Dragdrop",
// otherwise IDataObject is ambiguous in the Windows SDK header (C++Builder 13)
#include <mshtmhst.h>

#include <Vcl.Consts.hpp>

#include <GUITools.h>
#include <HelpWin.h>
#include <PasTools.hpp>
#include <Tools.h>
#include <TextsWin.h>
#include <VCLCommon.h>
#include <WinConfiguration.h>
#include <WinInterface.h>
