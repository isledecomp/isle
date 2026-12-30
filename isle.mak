# Microsoft Developer Studio Generated NMAKE File, Format Version 4.20
# ** DO NOT EDIT **

# TARGTYPE "Win32 (x86) Application" 0x0101
# TARGTYPE "Win32 (x86) Dynamic-Link Library" 0x0102
# TARGTYPE "Win32 (x86) Static Library" 0x0104

!IF "$(CFG)" == ""
CFG=ISLE - Win32 Release
!MESSAGE No configuration specified.  Defaulting to ISLE - Win32 Release.
!ENDIF 

!IF "$(CFG)" != "ISLE - Win32 Release" &&\
 "$(CFG)" != "ISLE - Win32 Debug" &&\
 "$(CFG)" != "CONFIG - Win32 Release" &&\
 "$(CFG)" != "CONFIG - Win32 Debug" &&\
 "$(CFG)" != "LEGO1 - Win32 Release" &&\
 "$(CFG)" != "LEGO1 - Win32 Debug" &&\
 "$(CFG)" != "misc - Win32 Release" &&\
 "$(CFG)" != "misc - Win32 Debug" &&\
 "$(CFG)" != "geom - Win32 Release" &&\
 "$(CFG)" != "geom - Win32 Debug" &&\
 "$(CFG)" != "mxdirectx - Win32 Release" &&\
 "$(CFG)" != "mxdirectx - Win32 Debug" &&\
 "$(CFG)" != "anim - Win32 Release" &&\
 "$(CFG)" != "anim - Win32 Debug" &&\
 "$(CFG)" != "shape - Win32 Release" &&\
 "$(CFG)" != "shape - Win32 Debug" &&\
 "$(CFG)" != "tglrl - Win32 Release" &&\
 "$(CFG)" != "tglrl - Win32 Debug" &&\
 "$(CFG)" != "realtime - Win32 Release" &&\
 "$(CFG)" != "realtime - Win32 Debug" &&\
 "$(CFG)" != "viewmanager - Win32 Release" &&\
 "$(CFG)" != "viewmanager - Win32 Debug" &&\
 "$(CFG)" != "roi - Win32 Release" &&\
 "$(CFG)" != "roi - Win32 Debug" &&\
 "$(CFG)" != "3dmanager - Win32 Release" &&\
 "$(CFG)" != "3dmanager - Win32 Debug" &&\
 "$(CFG)" != "omni - Win32 Release" &&\
 "$(CFG)" != "omni - Win32 Debug" &&\
 "$(CFG)" != "streamprovider - Win32 Release" &&\
 "$(CFG)" != "streamprovider - Win32 Debug"
!MESSAGE Invalid configuration "$(CFG)" specified.
!MESSAGE You can specify a configuration when running NMAKE on this makefile
!MESSAGE by defining the macro CFG on the command line.  For example:
!MESSAGE 
!MESSAGE NMAKE /f "isle.mak" CFG="ISLE - Win32 Release"
!MESSAGE 
!MESSAGE Possible choices for configuration are:
!MESSAGE 
!MESSAGE "ISLE - Win32 Release" (based on "Win32 (x86) Application")
!MESSAGE "ISLE - Win32 Debug" (based on "Win32 (x86) Application")
!MESSAGE "CONFIG - Win32 Release" (based on "Win32 (x86) Application")
!MESSAGE "CONFIG - Win32 Debug" (based on "Win32 (x86) Application")
!MESSAGE "LEGO1 - Win32 Release" (based on "Win32 (x86) Dynamic-Link Library")
!MESSAGE "LEGO1 - Win32 Debug" (based on "Win32 (x86) Dynamic-Link Library")
!MESSAGE "misc - Win32 Release" (based on "Win32 (x86) Static Library")
!MESSAGE "misc - Win32 Debug" (based on "Win32 (x86) Static Library")
!MESSAGE "geom - Win32 Release" (based on "Win32 (x86) Static Library")
!MESSAGE "geom - Win32 Debug" (based on "Win32 (x86) Static Library")
!MESSAGE "mxdirectx - Win32 Release" (based on "Win32 (x86) Static Library")
!MESSAGE "mxdirectx - Win32 Debug" (based on "Win32 (x86) Static Library")
!MESSAGE "anim - Win32 Release" (based on "Win32 (x86) Static Library")
!MESSAGE "anim - Win32 Debug" (based on "Win32 (x86) Static Library")
!MESSAGE "shape - Win32 Release" (based on "Win32 (x86) Static Library")
!MESSAGE "shape - Win32 Debug" (based on "Win32 (x86) Static Library")
!MESSAGE "tglrl - Win32 Release" (based on "Win32 (x86) Static Library")
!MESSAGE "tglrl - Win32 Debug" (based on "Win32 (x86) Static Library")
!MESSAGE "realtime - Win32 Release" (based on "Win32 (x86) Static Library")
!MESSAGE "realtime - Win32 Debug" (based on "Win32 (x86) Static Library")
!MESSAGE "viewmanager - Win32 Release" (based on "Win32 (x86) Static Library")
!MESSAGE "viewmanager - Win32 Debug" (based on "Win32 (x86) Static Library")
!MESSAGE "roi - Win32 Release" (based on "Win32 (x86) Static Library")
!MESSAGE "roi - Win32 Debug" (based on "Win32 (x86) Static Library")
!MESSAGE "3dmanager - Win32 Release" (based on "Win32 (x86) Static Library")
!MESSAGE "3dmanager - Win32 Debug" (based on "Win32 (x86) Static Library")
!MESSAGE "omni - Win32 Release" (based on "Win32 (x86) Static Library")
!MESSAGE "omni - Win32 Debug" (based on "Win32 (x86) Static Library")
!MESSAGE "streamprovider - Win32 Release" (based on "Win32 (x86) Static Library")
!MESSAGE "streamprovider - Win32 Debug" (based on "Win32 (x86) Static Library")
!MESSAGE 
!ERROR An invalid configuration is specified.
!ENDIF 

!IF "$(OS)" == "Windows_NT"
NULL=
!ELSE 
NULL=nul
!ENDIF 
################################################################################
# Begin Project
# PROP Target_Last_Scanned "ISLE - Win32 Release"

!IF  "$(CFG)" == "ISLE - Win32 Release"

# PROP BASE Use_MFC 0
# PROP BASE Use_Debug_Libraries 0
# PROP BASE Output_Dir "Release"
# PROP BASE Intermediate_Dir "Release\ISLE"
# PROP BASE Target_Dir ""
# PROP Use_MFC 0
# PROP Use_Debug_Libraries 0
# PROP Output_Dir "Release"
# PROP Intermediate_Dir "Release\ISLE"
# PROP Target_Dir ""
OUTDIR=.\Release
INTDIR=.\Release\ISLE

ALL : "LEGO1 - Win32 Release" "$(OUTDIR)\ISLE.EXE"

CLEAN : 
	-@erase "$(INTDIR)\isleapp.obj"
	-@erase "$(INTDIR)\isle.res"
	-@erase "$(OUTDIR)\ISLE.EXE"

"$(OUTDIR)" :
    if not exist "$(OUTDIR)/$(NULL)" mkdir "$(OUTDIR)"

"$(INTDIR)" :
    if not exist "$(INTDIR)/$(NULL)" mkdir "$(INTDIR)"

CPP=cl.exe
# ADD BASE CPP /nologo /MT /W3 /GX /Zi /O2 /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /FI"SMRTHEAP.HPP" /D "WIN32" /D "NDEBUG" /D "_WINDOWS" /D "ENABLE_DECOMP_ASSERTS" /D "ISLE_APP" /c
# ADD CPP /nologo /MT /W3 /GX /Zi /O2 /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /FI"SMRTHEAP.HPP" /D "WIN32" /D "NDEBUG" /D "_WINDOWS" /D "ENABLE_DECOMP_ASSERTS" /D "ISLE_APP" /c
CPP_PROJ=/nologo /MT /W3 /GX /Zi /O2 /I "util" /I "LEGO1" /I\
 "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include"\
 /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I\
 "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /FI"SMRTHEAP.HPP"\
 /D "WIN32" /D "NDEBUG" /D "_WINDOWS" /D "ENABLE_DECOMP_ASSERTS" /D "ISLE_APP"\
 /Fo"$(INTDIR)/" /Fd"$(INTDIR)/" /c
CPP_OBJS=.\Release\ISLE/
CPP_SBRS=.\.

.c{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.c{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

MTL=mktyplib.exe
# ADD BASE MTL /nologo /D "NDEBUG" /win32
# ADD MTL /nologo /D "NDEBUG" /win32
MTL_PROJ=/nologo /D "NDEBUG" /win32 
RSC=rc.exe
# ADD BASE RSC /l 0x409 /d "NDEBUG"
# ADD RSC /l 0x409 /d "NDEBUG"
RSC_PROJ=/l 0x409 /fo"$(INTDIR)/isle.res" /d "NDEBUG" 
BSC32=bscmake.exe
# ADD BASE BSC32 /nologo
# ADD BSC32 /nologo
BSC32_FLAGS=/nologo /o"$(OUTDIR)/ISLE.bsc" 
BSC32_SBRS= \
	
LINK32=link.exe
# ADD BASE LINK32 3rdparty\smartheap\SHLW32MT.LIB winmm.lib advapi32.lib gdi32.lib user32.lib dsound.lib Release/LEGO1.lib winspool.lib comdlg32.lib shell32.lib ole32.lib oleaut32.lib uuid.lib odbc32.lib odbccp32.lib /nologo /subsystem:windows /machine:I386
# ADD LINK32 3rdparty\smartheap\SHLW32MT.LIB winmm.lib advapi32.lib gdi32.lib user32.lib dsound.lib Release/LEGO1.lib winspool.lib comdlg32.lib shell32.lib ole32.lib oleaut32.lib uuid.lib odbc32.lib odbccp32.lib /nologo /subsystem:windows /machine:I386 /out:"Release/ISLE.EXE" /libpath:"3rdparty\dx5\lib" /OPT:REF
LINK32_FLAGS=3rdparty\smartheap\SHLW32MT.LIB winmm.lib advapi32.lib gdi32.lib\
 user32.lib dsound.lib Release/LEGO1.lib winspool.lib comdlg32.lib shell32.lib\
 ole32.lib oleaut32.lib uuid.lib odbc32.lib odbccp32.lib /nologo\
 /subsystem:windows /incremental:no /pdb:"$(OUTDIR)/ISLE.pdb" /machine:I386\
 /out:"Release/ISLE.EXE" /libpath:"3rdparty\dx5\lib" /OPT:REF
LINK32_OBJS= \
	"$(INTDIR)\isleapp.obj" \
	"$(INTDIR)\isle.res" \
	"$(OUTDIR)\LEGO1.lib"

"$(OUTDIR)\ISLE.EXE" : "$(OUTDIR)" $(DEF_FILE) $(LINK32_OBJS)
    $(LINK32) @<<
  $(LINK32_FLAGS) $(LINK32_OBJS)
<<

!ELSEIF  "$(CFG)" == "ISLE - Win32 Debug"

# PROP BASE Use_MFC 0
# PROP BASE Use_Debug_Libraries 1
# PROP BASE Output_Dir "Debug"
# PROP BASE Intermediate_Dir "Debug\ISLE"
# PROP BASE Target_Dir ""
# PROP Use_MFC 0
# PROP Use_Debug_Libraries 1
# PROP Output_Dir "Debug"
# PROP Intermediate_Dir "Debug\ISLE"
# PROP Target_Dir ""
OUTDIR=.\Debug
INTDIR=.\Debug\ISLE

ALL : "LEGO1 - Win32 Debug" "$(OUTDIR)\ISLE.EXE"

CLEAN : 
	-@erase "$(INTDIR)\isleapp.obj"
	-@erase "$(INTDIR)\isle.res"
	-@erase "$(OUTDIR)\ISLE.EXE"

"$(OUTDIR)" :
    if not exist "$(OUTDIR)/$(NULL)" mkdir "$(OUTDIR)"

"$(INTDIR)" :
    if not exist "$(INTDIR)/$(NULL)" mkdir "$(INTDIR)"

CPP=cl.exe
# ADD BASE CPP /nologo /MTd /W3 /Gm /GX /Zi /Od /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /D "WIN32" /D "_DEBUG" /D "_WINDOWS" /D "ENABLE_DECOMP_ASSERTS" /D "ISLE_APP" /c
# ADD CPP /nologo /MTd /W3 /Gm /GX /Zi /Od /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /D "WIN32" /D "_DEBUG" /D "_WINDOWS" /D "ENABLE_DECOMP_ASSERTS" /D "ISLE_APP" /c
CPP_PROJ=/nologo /MTd /W3 /Gm /GX /Zi /Od /I "util" /I "LEGO1" /I\
 "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include"\
 /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I\
 "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /D "WIN32" /D\
 "_DEBUG" /D "_WINDOWS" /D "ENABLE_DECOMP_ASSERTS" /D "ISLE_APP"\
 /Fo"$(INTDIR)/" /Fd"$(INTDIR)/" /c
CPP_OBJS=.\Debug\ISLE/
CPP_SBRS=.\.

.c{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.c{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

MTL=mktyplib.exe
# ADD BASE MTL /nologo /D "_DEBUG" /win32
# ADD MTL /nologo /D "_DEBUG" /win32
MTL_PROJ=/nologo /D "_DEBUG" /win32 
RSC=rc.exe
# ADD BASE RSC /l 0x409 /d "_DEBUG"
# ADD RSC /l 0x409 /d "_DEBUG"
RSC_PROJ=/l 0x409 /fo"$(INTDIR)/isle.res" /d "_DEBUG" 
BSC32=bscmake.exe
# ADD BASE BSC32 /nologo
# ADD BSC32 /nologo
BSC32_FLAGS=/nologo /o"$(OUTDIR)/ISLE.bsc" 
BSC32_SBRS= \
	
LINK32=link.exe
# ADD BASE LINK32 winmm.lib advapi32.lib gdi32.lib user32.lib dsound.lib Debug/LEGO1.lib winspool.lib comdlg32.lib shell32.lib ole32.lib oleaut32.lib uuid.lib odbc32.lib odbccp32.lib /nologo /subsystem:windows /debug /machine:I386
# ADD LINK32 winmm.lib advapi32.lib gdi32.lib user32.lib dsound.lib Debug/LEGO1.lib winspool.lib comdlg32.lib shell32.lib ole32.lib oleaut32.lib uuid.lib odbc32.lib odbccp32.lib /nologo /subsystem:windows /debug /machine:I386 /out:"Debug/ISLE.EXE" /libpath:"3rdparty\dx5\lib" /OPT:REF
LINK32_FLAGS=winmm.lib advapi32.lib gdi32.lib user32.lib dsound.lib\
 Debug/LEGO1.lib winspool.lib comdlg32.lib shell32.lib ole32.lib oleaut32.lib\
 uuid.lib odbc32.lib odbccp32.lib /nologo /subsystem:windows /incremental:yes\
 /pdb:"$(OUTDIR)/ISLE.pdb" /debug /machine:I386 /out:"Debug/ISLE.EXE"\
 /libpath:"3rdparty\dx5\lib" /OPT:REF
LINK32_OBJS= \
	"$(INTDIR)\isleapp.obj" \
	"$(INTDIR)\isle.res" \
	"$(OUTDIR)\LEGO1.lib"

"$(OUTDIR)\ISLE.EXE" : "$(OUTDIR)" $(DEF_FILE) $(LINK32_OBJS)
    $(LINK32) @<<
  $(LINK32_FLAGS) $(LINK32_OBJS)
<<

!ELSEIF  "$(CFG)" == "CONFIG - Win32 Release"

# PROP BASE Use_MFC 2
# PROP BASE Use_Debug_Libraries 0
# PROP BASE Output_Dir "Release"
# PROP BASE Intermediate_Dir "Release\CONFIG"
# PROP BASE Target_Dir ""
# PROP Use_MFC 2
# PROP Use_Debug_Libraries 0
# PROP Output_Dir "Release"
# PROP Intermediate_Dir "Release\CONFIG"
# PROP Target_Dir ""
OUTDIR=.\Release
INTDIR=.\Release\CONFIG

ALL : "$(OUTDIR)\CONFIG.EXE"

CLEAN : 
	-@erase "$(INTDIR)\mxdirectxinfo.obj"
	-@erase "$(INTDIR)\legodxinfo.obj"
	-@erase "$(INTDIR)\config.obj"
	-@erase "$(INTDIR)\ConfigCommandLineInfo.obj"
	-@erase "$(INTDIR)\MainDlg.obj"
	-@erase "$(INTDIR)\detectdx5.obj"
	-@erase "$(INTDIR)\StdAfx.obj"
	-@erase "$(INTDIR)\config.res"
	-@erase "$(OUTDIR)\CONFIG.EXE"

"$(OUTDIR)" :
    if not exist "$(OUTDIR)/$(NULL)" mkdir "$(OUTDIR)"

"$(INTDIR)" :
    if not exist "$(INTDIR)/$(NULL)" mkdir "$(INTDIR)"

CPP=cl.exe
# ADD BASE CPP /nologo /MD /W3 /GX /Zi /O2 /I "util" /I "LEGO1" /I "3rdparty\dx5\inc" /D "WIN32" /D "NDEBUG" /D "_WINDOWS" /D DIRECT3D_VERSION=0x500 /D "ENABLE_DECOMP_ASSERTS" /D "MXDIRECTX_FOR_CONFIG" /D "_AFXDLL" /c
# ADD CPP /nologo /MD /W3 /GX /Zi /O2 /I "util" /I "LEGO1" /I "3rdparty\dx5\inc" /D "WIN32" /D "NDEBUG" /D "_WINDOWS" /D DIRECT3D_VERSION=0x500 /D "ENABLE_DECOMP_ASSERTS" /D "MXDIRECTX_FOR_CONFIG" /D "_AFXDLL" /c
CPP_PROJ=/nologo /MD /W3 /GX /Zi /O2 /I "util" /I "LEGO1" /I "3rdparty\dx5\inc"\
 /D "WIN32" /D "NDEBUG" /D "_WINDOWS" /D DIRECT3D_VERSION=0x500 /D\
 "ENABLE_DECOMP_ASSERTS" /D "MXDIRECTX_FOR_CONFIG" /D "_AFXDLL" /Fo"$(INTDIR)/"\
 /Fd"$(INTDIR)/" /c
CPP_OBJS=.\Release\CONFIG/
CPP_SBRS=.\.

.c{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.c{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

MTL=mktyplib.exe
# ADD BASE MTL /nologo /D "NDEBUG" /win32
# ADD MTL /nologo /D "NDEBUG" /win32
MTL_PROJ=/nologo /D "NDEBUG" /win32 
RSC=rc.exe
# ADD BASE RSC /l 0x409 /d "NDEBUG" /d "_AFXDLL"
# ADD RSC /l 0x409 /d "NDEBUG" /d "_AFXDLL"
RSC_PROJ=/l 0x409 /fo"$(INTDIR)/config.res" /d "NDEBUG" /d "_AFXDLL" 
BSC32=bscmake.exe
# ADD BASE BSC32 /nologo
# ADD BSC32 /nologo
BSC32_FLAGS=/nologo /o"$(OUTDIR)/CONFIG.bsc" 
BSC32_SBRS= \
	
LINK32=link.exe
# ADD BASE LINK32 ddraw.lib dsound.lib dxguid.lib mfc42.lib mfcs42.lib msvcrt.lib kernel32.lib user32.lib gdi32.lib winspool.lib comdlg32.lib advapi32.lib shell32.lib ole32.lib oleaut32.lib uuid.lib odbc32.lib odbccp32.lib /nologo /subsystem:windows /machine:I386
# ADD LINK32 ddraw.lib dsound.lib dxguid.lib mfc42.lib mfcs42.lib msvcrt.lib kernel32.lib user32.lib gdi32.lib winspool.lib comdlg32.lib advapi32.lib shell32.lib ole32.lib oleaut32.lib uuid.lib odbc32.lib odbccp32.lib /nologo /subsystem:windows /machine:I386 /out:"Release/CONFIG.EXE" /libpath:"3rdparty\dx5\lib" /OPT:REF
LINK32_FLAGS=ddraw.lib dsound.lib dxguid.lib mfc42.lib mfcs42.lib msvcrt.lib\
 kernel32.lib user32.lib gdi32.lib winspool.lib comdlg32.lib advapi32.lib\
 shell32.lib ole32.lib oleaut32.lib uuid.lib odbc32.lib odbccp32.lib /nologo\
 /subsystem:windows /incremental:no /pdb:"$(OUTDIR)/CONFIG.pdb" /machine:I386\
 /out:"Release/CONFIG.EXE" /libpath:"3rdparty\dx5\lib" /OPT:REF
LINK32_OBJS= \
	"$(INTDIR)\mxdirectxinfo.obj" \
	"$(INTDIR)\legodxinfo.obj" \
	"$(INTDIR)\config.obj" \
	"$(INTDIR)\ConfigCommandLineInfo.obj" \
	"$(INTDIR)\MainDlg.obj" \
	"$(INTDIR)\detectdx5.obj" \
	"$(INTDIR)\StdAfx.obj" \
	"$(INTDIR)\config.res"

"$(OUTDIR)\CONFIG.EXE" : "$(OUTDIR)" $(DEF_FILE) $(LINK32_OBJS)
    $(LINK32) @<<
  $(LINK32_FLAGS) $(LINK32_OBJS)
<<

!ELSEIF  "$(CFG)" == "CONFIG - Win32 Debug"

# PROP BASE Use_MFC 2
# PROP BASE Use_Debug_Libraries 1
# PROP BASE Output_Dir "Debug"
# PROP BASE Intermediate_Dir "Debug\CONFIG"
# PROP BASE Target_Dir ""
# PROP Use_MFC 2
# PROP Use_Debug_Libraries 1
# PROP Output_Dir "Debug"
# PROP Intermediate_Dir "Debug\CONFIG"
# PROP Target_Dir ""
OUTDIR=.\Debug
INTDIR=.\Debug\CONFIG

ALL : "$(OUTDIR)\CONFIG.EXE"

CLEAN : 
	-@erase "$(INTDIR)\mxdirectxinfo.obj"
	-@erase "$(INTDIR)\legodxinfo.obj"
	-@erase "$(INTDIR)\config.obj"
	-@erase "$(INTDIR)\ConfigCommandLineInfo.obj"
	-@erase "$(INTDIR)\MainDlg.obj"
	-@erase "$(INTDIR)\detectdx5.obj"
	-@erase "$(INTDIR)\StdAfx.obj"
	-@erase "$(INTDIR)\config.res"
	-@erase "$(OUTDIR)\CONFIG.EXE"

"$(OUTDIR)" :
    if not exist "$(OUTDIR)/$(NULL)" mkdir "$(OUTDIR)"

"$(INTDIR)" :
    if not exist "$(INTDIR)/$(NULL)" mkdir "$(INTDIR)"

CPP=cl.exe
# ADD BASE CPP /nologo /MDd /W3 /Gm /GX /Zi /Od /I "util" /I "LEGO1" /I "3rdparty\dx5\inc" /D "WIN32" /D "_DEBUG" /D "_WINDOWS" /D DIRECT3D_VERSION=0x500 /D "ENABLE_DECOMP_ASSERTS" /D "MXDIRECTX_FOR_CONFIG" /D "_AFXDLL" /c
# ADD CPP /nologo /MDd /W3 /Gm /GX /Zi /Od /I "util" /I "LEGO1" /I "3rdparty\dx5\inc" /D "WIN32" /D "_DEBUG" /D "_WINDOWS" /D DIRECT3D_VERSION=0x500 /D "ENABLE_DECOMP_ASSERTS" /D "MXDIRECTX_FOR_CONFIG" /D "_AFXDLL" /c
CPP_PROJ=/nologo /MDd /W3 /Gm /GX /Zi /Od /I "util" /I "LEGO1" /I\
 "3rdparty\dx5\inc" /D "WIN32" /D "_DEBUG" /D "_WINDOWS" /D\
 DIRECT3D_VERSION=0x500 /D "ENABLE_DECOMP_ASSERTS" /D "MXDIRECTX_FOR_CONFIG" /D\
 "_AFXDLL" /Fo"$(INTDIR)/" /Fd"$(INTDIR)/" /c
CPP_OBJS=.\Debug\CONFIG/
CPP_SBRS=.\.

.c{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.c{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

MTL=mktyplib.exe
# ADD BASE MTL /nologo /D "_DEBUG" /win32
# ADD MTL /nologo /D "_DEBUG" /win32
MTL_PROJ=/nologo /D "_DEBUG" /win32 
RSC=rc.exe
# ADD BASE RSC /l 0x409 /d "_DEBUG" /d "_AFXDLL"
# ADD RSC /l 0x409 /d "_DEBUG" /d "_AFXDLL"
RSC_PROJ=/l 0x409 /fo"$(INTDIR)/config.res" /d "_DEBUG" /d "_AFXDLL" 
BSC32=bscmake.exe
# ADD BASE BSC32 /nologo
# ADD BSC32 /nologo
BSC32_FLAGS=/nologo /o"$(OUTDIR)/CONFIG.bsc" 
BSC32_SBRS= \
	
LINK32=link.exe
# ADD BASE LINK32 ddraw.lib dsound.lib dxguid.lib mfc42d.lib mfcs42d.lib msvcrtd.lib kernel32.lib user32.lib gdi32.lib winspool.lib comdlg32.lib advapi32.lib shell32.lib ole32.lib oleaut32.lib uuid.lib odbc32.lib odbccp32.lib /nologo /subsystem:windows /debug /machine:I386
# ADD LINK32 ddraw.lib dsound.lib dxguid.lib mfc42d.lib mfcs42d.lib msvcrtd.lib kernel32.lib user32.lib gdi32.lib winspool.lib comdlg32.lib advapi32.lib shell32.lib ole32.lib oleaut32.lib uuid.lib odbc32.lib odbccp32.lib /nologo /subsystem:windows /debug /machine:I386 /out:"Debug/CONFIG.EXE" /libpath:"3rdparty\dx5\lib" /OPT:REF
LINK32_FLAGS=ddraw.lib dsound.lib dxguid.lib mfc42d.lib mfcs42d.lib msvcrtd.lib\
 kernel32.lib user32.lib gdi32.lib winspool.lib comdlg32.lib advapi32.lib\
 shell32.lib ole32.lib oleaut32.lib uuid.lib odbc32.lib odbccp32.lib /nologo\
 /subsystem:windows /incremental:yes /pdb:"$(OUTDIR)/CONFIG.pdb" /debug\
 /machine:I386 /out:"Debug/CONFIG.EXE" /libpath:"3rdparty\dx5\lib" /OPT:REF
LINK32_OBJS= \
	"$(INTDIR)\mxdirectxinfo.obj" \
	"$(INTDIR)\legodxinfo.obj" \
	"$(INTDIR)\config.obj" \
	"$(INTDIR)\ConfigCommandLineInfo.obj" \
	"$(INTDIR)\MainDlg.obj" \
	"$(INTDIR)\detectdx5.obj" \
	"$(INTDIR)\StdAfx.obj" \
	"$(INTDIR)\config.res"

"$(OUTDIR)\CONFIG.EXE" : "$(OUTDIR)" $(DEF_FILE) $(LINK32_OBJS)
    $(LINK32) @<<
  $(LINK32_FLAGS) $(LINK32_OBJS)
<<

!ELSEIF  "$(CFG)" == "LEGO1 - Win32 Release"

# PROP BASE Use_MFC 0
# PROP BASE Use_Debug_Libraries 0
# PROP BASE Output_Dir "Release"
# PROP BASE Intermediate_Dir "Release\LEGO1"
# PROP BASE Target_Dir ""
# PROP Use_MFC 0
# PROP Use_Debug_Libraries 0
# PROP Output_Dir "Release"
# PROP Intermediate_Dir "Release\LEGO1"
# PROP Target_Dir ""
OUTDIR=.\Release
INTDIR=.\Release\LEGO1

ALL : "misc - Win32 Release" "geom - Win32 Release" "mxdirectx - Win32 Release"\
 "anim - Win32 Release" "shape - Win32 Release" "tglrl - Win32 Release"\
 "realtime - Win32 Release" "viewmanager - Win32 Release" "roi - Win32 Release"\
 "3dmanager - Win32 Release" "omni - Win32 Release"\
 "streamprovider - Win32 Release" "$(OUTDIR)\LEGO1.DLL"

CLEAN : 
	-@erase "$(INTDIR)\score.obj"
	-@erase "$(INTDIR)\helicopter.obj"
	-@erase "$(INTDIR)\gasstation.obj"
	-@erase "$(INTDIR)\legocachsound.obj"
	-@erase "$(INTDIR)\legoobjectfactory.obj"
	-@erase "$(INTDIR)\skateboard.obj"
	-@erase "$(INTDIR)\legoentity.obj"
	-@erase "$(INTDIR)\lego3dsound.obj"
	-@erase "$(INTDIR)\legocameracontroller.obj"
	-@erase "$(INTDIR)\legoracers.obj"
	-@erase "$(INTDIR)\legoraceactor.obj"
	-@erase "$(INTDIR)\legostate.obj"
	-@erase "$(INTDIR)\buildings.obj"
	-@erase "$(INTDIR)\misc.obj"
	-@erase "$(INTDIR)\legorace.obj"
	-@erase "$(INTDIR)\pizzeria.obj"
	-@erase "$(INTDIR)\elevatorbottom.obj"
	-@erase "$(INTDIR)\legoloadcachesoundpresenter.obj"
	-@erase "$(INTDIR)\act2actor.obj"
	-@erase "$(INTDIR)\islepathactor.obj"
	-@erase "$(INTDIR)\legopathstruct.obj"
	-@erase "$(INTDIR)\legoanimactor.obj"
	-@erase "$(INTDIR)\legoworld.obj"
	-@erase "$(INTDIR)\legocarbuild.obj"
	-@erase "$(INTDIR)\legoplantmanager.obj"
	-@erase "$(INTDIR)\bumpbouy.obj"
	-@erase "$(INTDIR)\modeldb.obj"
	-@erase "$(INTDIR)\racecar.obj"
	-@erase "$(INTDIR)\legocontrolmanager.obj"
	-@erase "$(INTDIR)\legosoundmanager.obj"
	-@erase "$(INTDIR)\legoextraactor.obj"
	-@erase "$(INTDIR)\isleactor.obj"
	-@erase "$(INTDIR)\radio.obj"
	-@erase "$(INTDIR)\legoactor.obj"
	-@erase "$(INTDIR)\legopathactor.obj"
	-@erase "$(INTDIR)\legobuildingmanager.obj"
	-@erase "$(INTDIR)\isle.obj"
	-@erase "$(INTDIR)\motorcycle.obj"
	-@erase "$(INTDIR)\ambulance.obj"
	-@erase "$(INTDIR)\infocenterdoor.obj"
	-@erase "$(INTDIR)\legovariables.obj"
	-@erase "$(INTDIR)\pizza.obj"
	-@erase "$(INTDIR)\legogamestate.obj"
	-@erase "$(INTDIR)\legocachesoundmanager.obj"
	-@erase "$(INTDIR)\legoutils.obj"
	-@erase "$(INTDIR)\act3actors.obj"
	-@erase "$(INTDIR)\legometerpresenter.obj"
	-@erase "$(INTDIR)\legoactioncontrolpresenter.obj"
	-@erase "$(INTDIR)\mxcontrolpresenter.obj"
	-@erase "$(INTDIR)\legopathpresenter.obj"
	-@erase "$(INTDIR)\legophoneme.obj"
	-@erase "$(INTDIR)\legopathcontroller.obj"
	-@erase "$(INTDIR)\lego3dwavepresenter.obj"
	-@erase "$(INTDIR)\legoanimmmpresenter.obj"
	-@erase "$(INTDIR)\mxtransitionmanager.obj"
	-@erase "$(INTDIR)\towtrack.obj"
	-@erase "$(INTDIR)\act2policestation.obj"
	-@erase "$(INTDIR)\legophonemepresenter.obj"
	-@erase "$(INTDIR)\legotexturepresenter.obj"
	-@erase "$(INTDIR)\legoact2.obj"
	-@erase "$(INTDIR)\scripts.obj"
	-@erase "$(INTDIR)\legoentitypresenter.obj"
	-@erase "$(INTDIR)\act3ammo.obj"
	-@erase "$(INTDIR)\legonavcontroller.obj"
	-@erase "$(INTDIR)\legopathboundary.obj"
	-@erase "$(INTDIR)\legomain.obj"
	-@erase "$(INTDIR)\legoinputmanager.obj"
	-@erase "$(INTDIR)\legoracemap.obj"
	-@erase "$(INTDIR)\jukebox.obj"
	-@erase "$(INTDIR)\legoflctexturepresenter.obj"
	-@erase "$(INTDIR)\police.obj"
	-@erase "$(INTDIR)\legoanimationmanager.obj"
	-@erase "$(INTDIR)\legopovcontroller.obj"
	-@erase "$(INTDIR)\legotesttimer.obj"
	-@erase "$(INTDIR)\legotextureinfo.obj"
	-@erase "$(INTDIR)\doors.obj"
	-@erase "$(INTDIR)\legoworldpresenter.obj"
	-@erase "$(INTDIR)\dunebuggy.obj"
	-@erase "$(INTDIR)\legoanimpresenter.obj"
	-@erase "$(INTDIR)\infocenter.obj"
	-@erase "$(INTDIR)\raceskel.obj"
	-@erase "$(INTDIR)\act3.obj"
	-@erase "$(INTDIR)\mxcompositemediapresenter.obj"
	-@erase "$(INTDIR)\hospital.obj"
	-@erase "$(INTDIR)\bike.obj"
	-@erase "$(INTDIR)\legoactorpresenter.obj"
	-@erase "$(INTDIR)\registrationbook.obj"
	-@erase "$(INTDIR)\legocarbuildpresenter.obj"
	-@erase "$(INTDIR)\legopalettepresenter.obj"
	-@erase "$(INTDIR)\act2brick.obj"
	-@erase "$(INTDIR)\legovideomanager.obj"
	-@erase "$(INTDIR)\legopartpresenter.obj"
	-@erase "$(INTDIR)\jetski.obj"
	-@erase "$(INTDIR)\mxbackgroundaudiomanager.obj"
	-@erase "$(INTDIR)\legomodelpresenter.obj"
	-@erase "$(INTDIR)\legoracespecial.obj"
	-@erase "$(INTDIR)\historybook.obj"
	-@erase "$(INTDIR)\legocharactermanager.obj"
	-@erase "$(INTDIR)\jukeboxentity.obj"
	-@erase "$(INTDIR)\lego1.res"
	-@erase "$(OUTDIR)\LEGO1.DLL"

"$(OUTDIR)" :
    if not exist "$(OUTDIR)/$(NULL)" mkdir "$(OUTDIR)"

"$(INTDIR)" :
    if not exist "$(INTDIR)/$(NULL)" mkdir "$(INTDIR)"

CPP=cl.exe
# ADD BASE CPP /nologo /MT /W3 /GX /Zi /O2 /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /FI"SMRTHEAP.HPP" /D "WIN32" /D "NDEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS" /c
# ADD CPP /nologo /MT /W3 /GX /Zi /O2 /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /FI"SMRTHEAP.HPP" /D "WIN32" /D "NDEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS" /c
CPP_PROJ=/nologo /MT /W3 /GX /Zi /O2 /I "util" /I "LEGO1" /I\
 "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include"\
 /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I\
 "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /FI"SMRTHEAP.HPP"\
 /D "WIN32" /D "NDEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D\
 "ENABLE_DECOMP_ASSERTS" /Fo"$(INTDIR)/" /Fd"$(INTDIR)/" /c
CPP_OBJS=.\Release\LEGO1/
CPP_SBRS=.\.

.c{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.c{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

MTL=mktyplib.exe
# ADD BASE MTL /nologo /D "NDEBUG" /win32
# ADD MTL /nologo /D "NDEBUG" /win32
MTL_PROJ=/nologo /D "NDEBUG" /win32 
RSC=rc.exe
# ADD BASE RSC /l 0x409 /d "NDEBUG"
# ADD RSC /l 0x409 /d "NDEBUG"
RSC_PROJ=/l 0x409 /fo"$(INTDIR)/lego1.res" /d "NDEBUG" 
BSC32=bscmake.exe
# ADD BASE BSC32 /nologo
# ADD BSC32 /nologo
BSC32_FLAGS=/nologo /o"$(OUTDIR)/LEGO1.bsc" 
BSC32_SBRS= \
	
LINK32=link.exe
# ADD BASE LINK32 3rdparty\smartheap\SHLW32MT.LIB libcmt.lib oldnames.lib winmm.lib dinput.lib dsound.lib ddraw.lib kernel32.lib user32.lib gdi32.lib d3drm.lib dxguid.lib Release/misc.lib Release/geom.lib Release/mxdirectx.lib Release/anim.lib Release/shape.lib Release/tglrl.lib Release/realtime.lib Release/viewmanager.lib Release/roi.lib Release/3dmanager.lib Release/omni.lib 3rdparty\smacker\smackw32.lib Release/streamprovider.lib winspool.lib comdlg32.lib advapi32.lib shell32.lib ole32.lib oleaut32.lib uuid.lib odbc32.lib odbccp32.lib /nologo /subsystem:windows /dll /machine:I386
# ADD LINK32 3rdparty\smartheap\SHLW32MT.LIB libcmt.lib oldnames.lib winmm.lib dinput.lib dsound.lib ddraw.lib kernel32.lib user32.lib gdi32.lib d3drm.lib dxguid.lib Release/misc.lib Release/geom.lib Release/mxdirectx.lib Release/anim.lib Release/shape.lib Release/tglrl.lib Release/realtime.lib Release/viewmanager.lib Release/roi.lib Release/3dmanager.lib Release/omni.lib 3rdparty\smacker\smackw32.lib Release/streamprovider.lib winspool.lib comdlg32.lib advapi32.lib shell32.lib ole32.lib oleaut32.lib uuid.lib odbc32.lib odbccp32.lib /nologo /subsystem:windows /dll /machine:I386 /out:"Release/LEGO1.DLL" /implib:"Release/LEGO1.lib" /libpath:"3rdparty\dx5\lib" /OPT:REF
LINK32_FLAGS=3rdparty\smartheap\SHLW32MT.LIB libcmt.lib oldnames.lib winmm.lib\
 dinput.lib dsound.lib ddraw.lib kernel32.lib user32.lib gdi32.lib d3drm.lib\
 dxguid.lib Release/misc.lib Release/geom.lib Release/mxdirectx.lib\
 Release/anim.lib Release/shape.lib Release/tglrl.lib Release/realtime.lib\
 Release/viewmanager.lib Release/roi.lib Release/3dmanager.lib Release/omni.lib\
 3rdparty\smacker\smackw32.lib Release/streamprovider.lib winspool.lib\
 comdlg32.lib advapi32.lib shell32.lib ole32.lib oleaut32.lib uuid.lib\
 odbc32.lib odbccp32.lib /nologo /subsystem:windows /dll /incremental:no\
 /pdb:"$(OUTDIR)/LEGO1.pdb" /machine:I386 /def:".\LEGO1\LegoOmni.def"\
 /out:"Release/LEGO1.DLL" /implib:"Release/LEGO1.lib"\
 /libpath:"3rdparty\dx5\lib" /OPT:REF
DEF_FILE= \
	".\LEGO1\LegoOmni.def"
LINK32_OBJS= \
	"$(INTDIR)\score.obj" \
	"$(INTDIR)\helicopter.obj" \
	"$(INTDIR)\gasstation.obj" \
	"$(INTDIR)\legocachsound.obj" \
	"$(INTDIR)\legoobjectfactory.obj" \
	"$(INTDIR)\skateboard.obj" \
	"$(INTDIR)\legoentity.obj" \
	"$(INTDIR)\lego3dsound.obj" \
	"$(INTDIR)\legocameracontroller.obj" \
	"$(INTDIR)\legoracers.obj" \
	"$(INTDIR)\legoraceactor.obj" \
	"$(INTDIR)\legostate.obj" \
	"$(INTDIR)\buildings.obj" \
	"$(INTDIR)\misc.obj" \
	"$(INTDIR)\legorace.obj" \
	"$(INTDIR)\pizzeria.obj" \
	"$(INTDIR)\elevatorbottom.obj" \
	"$(INTDIR)\legoloadcachesoundpresenter.obj" \
	"$(INTDIR)\act2actor.obj" \
	"$(INTDIR)\islepathactor.obj" \
	"$(INTDIR)\legopathstruct.obj" \
	"$(INTDIR)\legoanimactor.obj" \
	"$(INTDIR)\legoworld.obj" \
	"$(INTDIR)\legocarbuild.obj" \
	"$(INTDIR)\legoplantmanager.obj" \
	"$(INTDIR)\bumpbouy.obj" \
	"$(INTDIR)\modeldb.obj" \
	"$(INTDIR)\racecar.obj" \
	"$(INTDIR)\legocontrolmanager.obj" \
	"$(INTDIR)\legosoundmanager.obj" \
	"$(INTDIR)\legoextraactor.obj" \
	"$(INTDIR)\isleactor.obj" \
	"$(INTDIR)\radio.obj" \
	"$(INTDIR)\legoactor.obj" \
	"$(INTDIR)\legopathactor.obj" \
	"$(INTDIR)\legobuildingmanager.obj" \
	"$(INTDIR)\isle.obj" \
	"$(INTDIR)\motorcycle.obj" \
	"$(INTDIR)\ambulance.obj" \
	"$(INTDIR)\infocenterdoor.obj" \
	"$(INTDIR)\legovariables.obj" \
	"$(INTDIR)\pizza.obj" \
	"$(INTDIR)\legogamestate.obj" \
	"$(INTDIR)\legocachesoundmanager.obj" \
	"$(INTDIR)\legoutils.obj" \
	"$(INTDIR)\act3actors.obj" \
	"$(INTDIR)\legometerpresenter.obj" \
	"$(INTDIR)\legoactioncontrolpresenter.obj" \
	"$(INTDIR)\mxcontrolpresenter.obj" \
	"$(INTDIR)\legopathpresenter.obj" \
	"$(INTDIR)\legophoneme.obj" \
	"$(INTDIR)\legopathcontroller.obj" \
	"$(INTDIR)\lego3dwavepresenter.obj" \
	"$(INTDIR)\legoanimmmpresenter.obj" \
	"$(INTDIR)\mxtransitionmanager.obj" \
	"$(INTDIR)\towtrack.obj" \
	"$(INTDIR)\act2policestation.obj" \
	"$(INTDIR)\legophonemepresenter.obj" \
	"$(INTDIR)\legotexturepresenter.obj" \
	"$(INTDIR)\legoact2.obj" \
	"$(INTDIR)\scripts.obj" \
	"$(INTDIR)\legoentitypresenter.obj" \
	"$(INTDIR)\act3ammo.obj" \
	"$(INTDIR)\legonavcontroller.obj" \
	"$(INTDIR)\legopathboundary.obj" \
	"$(INTDIR)\legomain.obj" \
	"$(INTDIR)\legoinputmanager.obj" \
	"$(INTDIR)\legoracemap.obj" \
	"$(INTDIR)\jukebox.obj" \
	"$(INTDIR)\legoflctexturepresenter.obj" \
	"$(INTDIR)\police.obj" \
	"$(INTDIR)\legoanimationmanager.obj" \
	"$(INTDIR)\legopovcontroller.obj" \
	"$(INTDIR)\legotesttimer.obj" \
	"$(INTDIR)\legotextureinfo.obj" \
	"$(INTDIR)\doors.obj" \
	"$(INTDIR)\legoworldpresenter.obj" \
	"$(INTDIR)\dunebuggy.obj" \
	"$(INTDIR)\legoanimpresenter.obj" \
	"$(INTDIR)\infocenter.obj" \
	"$(INTDIR)\raceskel.obj" \
	"$(INTDIR)\act3.obj" \
	"$(INTDIR)\mxcompositemediapresenter.obj" \
	"$(INTDIR)\hospital.obj" \
	"$(INTDIR)\bike.obj" \
	"$(INTDIR)\legoactorpresenter.obj" \
	"$(INTDIR)\registrationbook.obj" \
	"$(INTDIR)\legocarbuildpresenter.obj" \
	"$(INTDIR)\legopalettepresenter.obj" \
	"$(INTDIR)\act2brick.obj" \
	"$(INTDIR)\legovideomanager.obj" \
	"$(INTDIR)\legopartpresenter.obj" \
	"$(INTDIR)\jetski.obj" \
	"$(INTDIR)\mxbackgroundaudiomanager.obj" \
	"$(INTDIR)\legomodelpresenter.obj" \
	"$(INTDIR)\legoracespecial.obj" \
	"$(INTDIR)\historybook.obj" \
	"$(INTDIR)\legocharactermanager.obj" \
	"$(INTDIR)\jukeboxentity.obj" \
	"$(INTDIR)\lego1.res" \
	"$(OUTDIR)\misc.lib" \
	"$(OUTDIR)\geom.lib" \
	"$(OUTDIR)\mxdirectx.lib" \
	"$(OUTDIR)\anim.lib" \
	"$(OUTDIR)\shape.lib" \
	"$(OUTDIR)\tglrl.lib" \
	"$(OUTDIR)\realtime.lib" \
	"$(OUTDIR)\viewmanager.lib" \
	"$(OUTDIR)\roi.lib" \
	"$(OUTDIR)\3dmanager.lib" \
	"$(OUTDIR)\omni.lib" \
	"$(OUTDIR)\streamprovider.lib"

"$(OUTDIR)\LEGO1.DLL" : "$(OUTDIR)" $(DEF_FILE) $(LINK32_OBJS)
    $(LINK32) @<<
  $(LINK32_FLAGS) $(LINK32_OBJS)
<<

!ELSEIF  "$(CFG)" == "LEGO1 - Win32 Debug"

# PROP BASE Use_MFC 0
# PROP BASE Use_Debug_Libraries 1
# PROP BASE Output_Dir "Debug"
# PROP BASE Intermediate_Dir "Debug\LEGO1"
# PROP BASE Target_Dir ""
# PROP Use_MFC 0
# PROP Use_Debug_Libraries 1
# PROP Output_Dir "Debug"
# PROP Intermediate_Dir "Debug\LEGO1"
# PROP Target_Dir ""
OUTDIR=.\Debug
INTDIR=.\Debug\LEGO1

ALL : "misc - Win32 Debug" "geom - Win32 Debug" "mxdirectx - Win32 Debug"\
 "anim - Win32 Debug" "shape - Win32 Debug" "tglrl - Win32 Debug"\
 "realtime - Win32 Debug" "viewmanager - Win32 Debug" "roi - Win32 Debug"\
 "3dmanager - Win32 Debug" "omni - Win32 Debug" "streamprovider - Win32 Debug"\
 "$(OUTDIR)\LEGO1.DLL"

CLEAN : 
	-@erase "$(INTDIR)\score.obj"
	-@erase "$(INTDIR)\helicopter.obj"
	-@erase "$(INTDIR)\gasstation.obj"
	-@erase "$(INTDIR)\legocachsound.obj"
	-@erase "$(INTDIR)\legoobjectfactory.obj"
	-@erase "$(INTDIR)\skateboard.obj"
	-@erase "$(INTDIR)\legoentity.obj"
	-@erase "$(INTDIR)\lego3dsound.obj"
	-@erase "$(INTDIR)\legocameracontroller.obj"
	-@erase "$(INTDIR)\legoracers.obj"
	-@erase "$(INTDIR)\legoraceactor.obj"
	-@erase "$(INTDIR)\legostate.obj"
	-@erase "$(INTDIR)\buildings.obj"
	-@erase "$(INTDIR)\misc.obj"
	-@erase "$(INTDIR)\legorace.obj"
	-@erase "$(INTDIR)\pizzeria.obj"
	-@erase "$(INTDIR)\elevatorbottom.obj"
	-@erase "$(INTDIR)\legoloadcachesoundpresenter.obj"
	-@erase "$(INTDIR)\act2actor.obj"
	-@erase "$(INTDIR)\islepathactor.obj"
	-@erase "$(INTDIR)\legopathstruct.obj"
	-@erase "$(INTDIR)\legoanimactor.obj"
	-@erase "$(INTDIR)\legoworld.obj"
	-@erase "$(INTDIR)\legocarbuild.obj"
	-@erase "$(INTDIR)\legoplantmanager.obj"
	-@erase "$(INTDIR)\bumpbouy.obj"
	-@erase "$(INTDIR)\modeldb.obj"
	-@erase "$(INTDIR)\racecar.obj"
	-@erase "$(INTDIR)\legocontrolmanager.obj"
	-@erase "$(INTDIR)\legosoundmanager.obj"
	-@erase "$(INTDIR)\legoextraactor.obj"
	-@erase "$(INTDIR)\isleactor.obj"
	-@erase "$(INTDIR)\radio.obj"
	-@erase "$(INTDIR)\legoactor.obj"
	-@erase "$(INTDIR)\legopathactor.obj"
	-@erase "$(INTDIR)\legobuildingmanager.obj"
	-@erase "$(INTDIR)\isle.obj"
	-@erase "$(INTDIR)\motorcycle.obj"
	-@erase "$(INTDIR)\ambulance.obj"
	-@erase "$(INTDIR)\infocenterdoor.obj"
	-@erase "$(INTDIR)\legovariables.obj"
	-@erase "$(INTDIR)\pizza.obj"
	-@erase "$(INTDIR)\legogamestate.obj"
	-@erase "$(INTDIR)\legocachesoundmanager.obj"
	-@erase "$(INTDIR)\legoutils.obj"
	-@erase "$(INTDIR)\act3actors.obj"
	-@erase "$(INTDIR)\legometerpresenter.obj"
	-@erase "$(INTDIR)\legoactioncontrolpresenter.obj"
	-@erase "$(INTDIR)\mxcontrolpresenter.obj"
	-@erase "$(INTDIR)\legopathpresenter.obj"
	-@erase "$(INTDIR)\legophoneme.obj"
	-@erase "$(INTDIR)\legopathcontroller.obj"
	-@erase "$(INTDIR)\lego3dwavepresenter.obj"
	-@erase "$(INTDIR)\legoanimmmpresenter.obj"
	-@erase "$(INTDIR)\mxtransitionmanager.obj"
	-@erase "$(INTDIR)\towtrack.obj"
	-@erase "$(INTDIR)\act2policestation.obj"
	-@erase "$(INTDIR)\legophonemepresenter.obj"
	-@erase "$(INTDIR)\legotexturepresenter.obj"
	-@erase "$(INTDIR)\legoact2.obj"
	-@erase "$(INTDIR)\scripts.obj"
	-@erase "$(INTDIR)\legoentitypresenter.obj"
	-@erase "$(INTDIR)\act3ammo.obj"
	-@erase "$(INTDIR)\legonavcontroller.obj"
	-@erase "$(INTDIR)\legopathboundary.obj"
	-@erase "$(INTDIR)\legomain.obj"
	-@erase "$(INTDIR)\legoinputmanager.obj"
	-@erase "$(INTDIR)\legoracemap.obj"
	-@erase "$(INTDIR)\jukebox.obj"
	-@erase "$(INTDIR)\legoflctexturepresenter.obj"
	-@erase "$(INTDIR)\police.obj"
	-@erase "$(INTDIR)\legoanimationmanager.obj"
	-@erase "$(INTDIR)\legopovcontroller.obj"
	-@erase "$(INTDIR)\legotesttimer.obj"
	-@erase "$(INTDIR)\legotextureinfo.obj"
	-@erase "$(INTDIR)\doors.obj"
	-@erase "$(INTDIR)\legoworldpresenter.obj"
	-@erase "$(INTDIR)\dunebuggy.obj"
	-@erase "$(INTDIR)\legoanimpresenter.obj"
	-@erase "$(INTDIR)\infocenter.obj"
	-@erase "$(INTDIR)\raceskel.obj"
	-@erase "$(INTDIR)\act3.obj"
	-@erase "$(INTDIR)\mxcompositemediapresenter.obj"
	-@erase "$(INTDIR)\hospital.obj"
	-@erase "$(INTDIR)\bike.obj"
	-@erase "$(INTDIR)\legoactorpresenter.obj"
	-@erase "$(INTDIR)\registrationbook.obj"
	-@erase "$(INTDIR)\legocarbuildpresenter.obj"
	-@erase "$(INTDIR)\legopalettepresenter.obj"
	-@erase "$(INTDIR)\act2brick.obj"
	-@erase "$(INTDIR)\legovideomanager.obj"
	-@erase "$(INTDIR)\legopartpresenter.obj"
	-@erase "$(INTDIR)\jetski.obj"
	-@erase "$(INTDIR)\mxbackgroundaudiomanager.obj"
	-@erase "$(INTDIR)\legomodelpresenter.obj"
	-@erase "$(INTDIR)\legoracespecial.obj"
	-@erase "$(INTDIR)\historybook.obj"
	-@erase "$(INTDIR)\legocharactermanager.obj"
	-@erase "$(INTDIR)\jukeboxentity.obj"
	-@erase "$(INTDIR)\lego1.res"
	-@erase "$(OUTDIR)\LEGO1.DLL"

"$(OUTDIR)" :
    if not exist "$(OUTDIR)/$(NULL)" mkdir "$(OUTDIR)"

"$(INTDIR)" :
    if not exist "$(INTDIR)/$(NULL)" mkdir "$(INTDIR)"

CPP=cl.exe
# ADD BASE CPP /nologo /MTd /W3 /Gm /GX /Zi /Od /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /D "WIN32" /D "_DEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS" /c
# ADD CPP /nologo /MTd /W3 /Gm /GX /Zi /Od /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /D "WIN32" /D "_DEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS" /c
CPP_PROJ=/nologo /MTd /W3 /Gm /GX /Zi /Od /I "util" /I "LEGO1" /I\
 "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include"\
 /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I\
 "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /D "WIN32" /D\
 "_DEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS"\
 /Fo"$(INTDIR)/" /Fd"$(INTDIR)/" /c
CPP_OBJS=.\Debug\LEGO1/
CPP_SBRS=.\.

.c{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.c{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

MTL=mktyplib.exe
# ADD BASE MTL /nologo /D "_DEBUG" /win32
# ADD MTL /nologo /D "_DEBUG" /win32
MTL_PROJ=/nologo /D "_DEBUG" /win32 
RSC=rc.exe
# ADD BASE RSC /l 0x409 /d "_DEBUG"
# ADD RSC /l 0x409 /d "_DEBUG"
RSC_PROJ=/l 0x409 /fo"$(INTDIR)/lego1.res" /d "_DEBUG" 
BSC32=bscmake.exe
# ADD BASE BSC32 /nologo
# ADD BSC32 /nologo
BSC32_FLAGS=/nologo /o"$(OUTDIR)/LEGO1.bsc" 
BSC32_SBRS= \
	
LINK32=link.exe
# ADD BASE LINK32 libcmtd.lib oldnames.lib winmm.lib dinput.lib dsound.lib ddraw.lib kernel32.lib user32.lib gdi32.lib d3drm.lib dxguid.lib Debug/misc.lib Debug/geom.lib Debug/mxdirectx.lib Debug/anim.lib Debug/shape.lib Debug/tglrl.lib Debug/realtime.lib Debug/viewmanager.lib Debug/roi.lib Debug/3dmanager.lib Debug/omni.lib 3rdparty\smacker\smackw32.lib Debug/streamprovider.lib winspool.lib comdlg32.lib advapi32.lib shell32.lib ole32.lib oleaut32.lib uuid.lib odbc32.lib odbccp32.lib /nologo /subsystem:windows /dll /debug /machine:I386
# ADD LINK32 libcmtd.lib oldnames.lib winmm.lib dinput.lib dsound.lib ddraw.lib kernel32.lib user32.lib gdi32.lib d3drm.lib dxguid.lib Debug/misc.lib Debug/geom.lib Debug/mxdirectx.lib Debug/anim.lib Debug/shape.lib Debug/tglrl.lib Debug/realtime.lib Debug/viewmanager.lib Debug/roi.lib Debug/3dmanager.lib Debug/omni.lib 3rdparty\smacker\smackw32.lib Debug/streamprovider.lib winspool.lib comdlg32.lib advapi32.lib shell32.lib ole32.lib oleaut32.lib uuid.lib odbc32.lib odbccp32.lib /nologo /subsystem:windows /dll /debug /machine:I386 /out:"Debug/LEGO1.DLL" /implib:"Debug/LEGO1.lib" /libpath:"3rdparty\dx5\lib" /OPT:REF
LINK32_FLAGS=libcmtd.lib oldnames.lib winmm.lib dinput.lib dsound.lib ddraw.lib\
 kernel32.lib user32.lib gdi32.lib d3drm.lib dxguid.lib Debug/misc.lib\
 Debug/geom.lib Debug/mxdirectx.lib Debug/anim.lib Debug/shape.lib\
 Debug/tglrl.lib Debug/realtime.lib Debug/viewmanager.lib Debug/roi.lib\
 Debug/3dmanager.lib Debug/omni.lib 3rdparty\smacker\smackw32.lib\
 Debug/streamprovider.lib winspool.lib comdlg32.lib advapi32.lib shell32.lib\
 ole32.lib oleaut32.lib uuid.lib odbc32.lib odbccp32.lib /nologo\
 /subsystem:windows /dll /incremental:yes /pdb:"$(OUTDIR)/LEGO1.pdb" /debug\
 /machine:I386 /def:".\LEGO1\LegoOmni.def" /out:"Debug/LEGO1.DLL"\
 /implib:"Debug/LEGO1.lib" /libpath:"3rdparty\dx5\lib" /OPT:REF
DEF_FILE= \
	".\LEGO1\LegoOmni.def"
LINK32_OBJS= \
	"$(INTDIR)\score.obj" \
	"$(INTDIR)\helicopter.obj" \
	"$(INTDIR)\gasstation.obj" \
	"$(INTDIR)\legocachsound.obj" \
	"$(INTDIR)\legoobjectfactory.obj" \
	"$(INTDIR)\skateboard.obj" \
	"$(INTDIR)\legoentity.obj" \
	"$(INTDIR)\lego3dsound.obj" \
	"$(INTDIR)\legocameracontroller.obj" \
	"$(INTDIR)\legoracers.obj" \
	"$(INTDIR)\legoraceactor.obj" \
	"$(INTDIR)\legostate.obj" \
	"$(INTDIR)\buildings.obj" \
	"$(INTDIR)\misc.obj" \
	"$(INTDIR)\legorace.obj" \
	"$(INTDIR)\pizzeria.obj" \
	"$(INTDIR)\elevatorbottom.obj" \
	"$(INTDIR)\legoloadcachesoundpresenter.obj" \
	"$(INTDIR)\act2actor.obj" \
	"$(INTDIR)\islepathactor.obj" \
	"$(INTDIR)\legopathstruct.obj" \
	"$(INTDIR)\legoanimactor.obj" \
	"$(INTDIR)\legoworld.obj" \
	"$(INTDIR)\legocarbuild.obj" \
	"$(INTDIR)\legoplantmanager.obj" \
	"$(INTDIR)\bumpbouy.obj" \
	"$(INTDIR)\modeldb.obj" \
	"$(INTDIR)\racecar.obj" \
	"$(INTDIR)\legocontrolmanager.obj" \
	"$(INTDIR)\legosoundmanager.obj" \
	"$(INTDIR)\legoextraactor.obj" \
	"$(INTDIR)\isleactor.obj" \
	"$(INTDIR)\radio.obj" \
	"$(INTDIR)\legoactor.obj" \
	"$(INTDIR)\legopathactor.obj" \
	"$(INTDIR)\legobuildingmanager.obj" \
	"$(INTDIR)\isle.obj" \
	"$(INTDIR)\motorcycle.obj" \
	"$(INTDIR)\ambulance.obj" \
	"$(INTDIR)\infocenterdoor.obj" \
	"$(INTDIR)\legovariables.obj" \
	"$(INTDIR)\pizza.obj" \
	"$(INTDIR)\legogamestate.obj" \
	"$(INTDIR)\legocachesoundmanager.obj" \
	"$(INTDIR)\legoutils.obj" \
	"$(INTDIR)\act3actors.obj" \
	"$(INTDIR)\legometerpresenter.obj" \
	"$(INTDIR)\legoactioncontrolpresenter.obj" \
	"$(INTDIR)\mxcontrolpresenter.obj" \
	"$(INTDIR)\legopathpresenter.obj" \
	"$(INTDIR)\legophoneme.obj" \
	"$(INTDIR)\legopathcontroller.obj" \
	"$(INTDIR)\lego3dwavepresenter.obj" \
	"$(INTDIR)\legoanimmmpresenter.obj" \
	"$(INTDIR)\mxtransitionmanager.obj" \
	"$(INTDIR)\towtrack.obj" \
	"$(INTDIR)\act2policestation.obj" \
	"$(INTDIR)\legophonemepresenter.obj" \
	"$(INTDIR)\legotexturepresenter.obj" \
	"$(INTDIR)\legoact2.obj" \
	"$(INTDIR)\scripts.obj" \
	"$(INTDIR)\legoentitypresenter.obj" \
	"$(INTDIR)\act3ammo.obj" \
	"$(INTDIR)\legonavcontroller.obj" \
	"$(INTDIR)\legopathboundary.obj" \
	"$(INTDIR)\legomain.obj" \
	"$(INTDIR)\legoinputmanager.obj" \
	"$(INTDIR)\legoracemap.obj" \
	"$(INTDIR)\jukebox.obj" \
	"$(INTDIR)\legoflctexturepresenter.obj" \
	"$(INTDIR)\police.obj" \
	"$(INTDIR)\legoanimationmanager.obj" \
	"$(INTDIR)\legopovcontroller.obj" \
	"$(INTDIR)\legotesttimer.obj" \
	"$(INTDIR)\legotextureinfo.obj" \
	"$(INTDIR)\doors.obj" \
	"$(INTDIR)\legoworldpresenter.obj" \
	"$(INTDIR)\dunebuggy.obj" \
	"$(INTDIR)\legoanimpresenter.obj" \
	"$(INTDIR)\infocenter.obj" \
	"$(INTDIR)\raceskel.obj" \
	"$(INTDIR)\act3.obj" \
	"$(INTDIR)\mxcompositemediapresenter.obj" \
	"$(INTDIR)\hospital.obj" \
	"$(INTDIR)\bike.obj" \
	"$(INTDIR)\legoactorpresenter.obj" \
	"$(INTDIR)\registrationbook.obj" \
	"$(INTDIR)\legocarbuildpresenter.obj" \
	"$(INTDIR)\legopalettepresenter.obj" \
	"$(INTDIR)\act2brick.obj" \
	"$(INTDIR)\legovideomanager.obj" \
	"$(INTDIR)\legopartpresenter.obj" \
	"$(INTDIR)\jetski.obj" \
	"$(INTDIR)\mxbackgroundaudiomanager.obj" \
	"$(INTDIR)\legomodelpresenter.obj" \
	"$(INTDIR)\legoracespecial.obj" \
	"$(INTDIR)\historybook.obj" \
	"$(INTDIR)\legocharactermanager.obj" \
	"$(INTDIR)\jukeboxentity.obj" \
	"$(INTDIR)\lego1.res" \
	"$(OUTDIR)\misc.lib" \
	"$(OUTDIR)\geom.lib" \
	"$(OUTDIR)\mxdirectx.lib" \
	"$(OUTDIR)\anim.lib" \
	"$(OUTDIR)\shape.lib" \
	"$(OUTDIR)\tglrl.lib" \
	"$(OUTDIR)\realtime.lib" \
	"$(OUTDIR)\viewmanager.lib" \
	"$(OUTDIR)\roi.lib" \
	"$(OUTDIR)\3dmanager.lib" \
	"$(OUTDIR)\omni.lib" \
	"$(OUTDIR)\streamprovider.lib"

"$(OUTDIR)\LEGO1.DLL" : "$(OUTDIR)" $(DEF_FILE) $(LINK32_OBJS)
    $(LINK32) @<<
  $(LINK32_FLAGS) $(LINK32_OBJS)
<<

!ELSEIF  "$(CFG)" == "misc - Win32 Release"

# PROP BASE Use_MFC 0
# PROP BASE Use_Debug_Libraries 0
# PROP BASE Output_Dir "Release"
# PROP BASE Intermediate_Dir "Release\misc"
# PROP BASE Target_Dir ""
# PROP Use_MFC 0
# PROP Use_Debug_Libraries 0
# PROP Output_Dir "Release"
# PROP Intermediate_Dir "Release\misc"
# PROP Target_Dir ""
OUTDIR=.\Release
INTDIR=.\Release\misc

ALL : "$(OUTDIR)\misc.lib"

CLEAN : 
	-@erase "$(INTDIR)\legotexture.obj"
	-@erase "$(INTDIR)\legostorage.obj"
	-@erase "$(INTDIR)\legoimage.obj"
	-@erase "$(INTDIR)\legocontainer.obj"
	-@erase "$(INTDIR)\legotree.obj"
	-@erase "$(OUTDIR)\misc.lib"

"$(OUTDIR)" :
    if not exist "$(OUTDIR)/$(NULL)" mkdir "$(OUTDIR)"

"$(INTDIR)" :
    if not exist "$(INTDIR)/$(NULL)" mkdir "$(INTDIR)"

CPP=cl.exe
# ADD BASE CPP /nologo /MT /W3 /GX /Zi /O2 /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /FI"SMRTHEAP.HPP" /D "WIN32" /D "NDEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS" /c
# ADD CPP /nologo /MT /W3 /GX /Zi /O2 /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /FI"SMRTHEAP.HPP" /D "WIN32" /D "NDEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS" /c
CPP_PROJ=/nologo /MT /W3 /GX /Zi /O2 /I "util" /I "LEGO1" /I\
 "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include"\
 /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I\
 "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /FI"SMRTHEAP.HPP"\
 /D "WIN32" /D "NDEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D\
 "ENABLE_DECOMP_ASSERTS" /Fo"$(INTDIR)/" /Fd"$(INTDIR)/" /c
CPP_OBJS=.\Release\misc/
CPP_SBRS=.\.

.c{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.c{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

RSC=rc.exe
# ADD BASE RSC /l 0x409 /d "NDEBUG"
# ADD RSC /l 0x409 /d "NDEBUG"
BSC32=bscmake.exe
# ADD BASE BSC32 /nologo
# ADD BSC32 /nologo
BSC32_FLAGS=/nologo /o"$(OUTDIR)/misc.bsc" 
BSC32_SBRS= \
	
LIB32=link.exe -lib
# ADD BASE LIB32 /nologo
# ADD LIB32 /nologo /out:"Release/misc.lib"
LIB32_FLAGS=/nologo /out:"Release/misc.lib"
LIB32_OBJS= \
	"$(INTDIR)\legotexture.obj" \
	"$(INTDIR)\legostorage.obj" \
	"$(INTDIR)\legoimage.obj" \
	"$(INTDIR)\legocontainer.obj" \
	"$(INTDIR)\legotree.obj"

"$(OUTDIR)\misc.lib" : "$(OUTDIR)" $(DEF_FILE) $(LIB32_OBJS)
    $(LIB32) @<<
  $(LIB32_FLAGS) $(LIB32_OBJS)
<<

!ELSEIF  "$(CFG)" == "misc - Win32 Debug"

# PROP BASE Use_MFC 0
# PROP BASE Use_Debug_Libraries 1
# PROP BASE Output_Dir "Debug"
# PROP BASE Intermediate_Dir "Debug\misc"
# PROP BASE Target_Dir ""
# PROP Use_MFC 0
# PROP Use_Debug_Libraries 1
# PROP Output_Dir "Debug"
# PROP Intermediate_Dir "Debug\misc"
# PROP Target_Dir ""
OUTDIR=.\Debug
INTDIR=.\Debug\misc

ALL : "$(OUTDIR)\misc.lib"

CLEAN : 
	-@erase "$(INTDIR)\legotexture.obj"
	-@erase "$(INTDIR)\legostorage.obj"
	-@erase "$(INTDIR)\legoimage.obj"
	-@erase "$(INTDIR)\legocontainer.obj"
	-@erase "$(INTDIR)\legotree.obj"
	-@erase "$(OUTDIR)\misc.lib"

"$(OUTDIR)" :
    if not exist "$(OUTDIR)/$(NULL)" mkdir "$(OUTDIR)"

"$(INTDIR)" :
    if not exist "$(INTDIR)/$(NULL)" mkdir "$(INTDIR)"

CPP=cl.exe
# ADD BASE CPP /nologo /MTd /W3 /Gm /GX /Zi /Od /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /D "WIN32" /D "_DEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS" /c
# ADD CPP /nologo /MTd /W3 /Gm /GX /Zi /Od /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /D "WIN32" /D "_DEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS" /c
CPP_PROJ=/nologo /MTd /W3 /Gm /GX /Zi /Od /I "util" /I "LEGO1" /I\
 "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include"\
 /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I\
 "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /D "WIN32" /D\
 "_DEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS"\
 /Fo"$(INTDIR)/" /Fd"$(INTDIR)/" /c
CPP_OBJS=.\Debug\misc/
CPP_SBRS=.\.

.c{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.c{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

RSC=rc.exe
# ADD BASE RSC /l 0x409 /d "_DEBUG"
# ADD RSC /l 0x409 /d "_DEBUG"
BSC32=bscmake.exe
# ADD BASE BSC32 /nologo
# ADD BSC32 /nologo
BSC32_FLAGS=/nologo /o"$(OUTDIR)/misc.bsc" 
BSC32_SBRS= \
	
LIB32=link.exe -lib
# ADD BASE LIB32 /nologo
# ADD LIB32 /nologo /out:"Debug/misc.lib"
LIB32_FLAGS=/nologo /out:"Debug/misc.lib"
LIB32_OBJS= \
	"$(INTDIR)\legotexture.obj" \
	"$(INTDIR)\legostorage.obj" \
	"$(INTDIR)\legoimage.obj" \
	"$(INTDIR)\legocontainer.obj" \
	"$(INTDIR)\legotree.obj"

"$(OUTDIR)\misc.lib" : "$(OUTDIR)" $(DEF_FILE) $(LIB32_OBJS)
    $(LIB32) @<<
  $(LIB32_FLAGS) $(LIB32_OBJS)
<<

!ELSEIF  "$(CFG)" == "geom - Win32 Release"

# PROP BASE Use_MFC 0
# PROP BASE Use_Debug_Libraries 0
# PROP BASE Output_Dir "Release"
# PROP BASE Intermediate_Dir "Release\geom"
# PROP BASE Target_Dir ""
# PROP Use_MFC 0
# PROP Use_Debug_Libraries 0
# PROP Output_Dir "Release"
# PROP Intermediate_Dir "Release\geom"
# PROP Target_Dir ""
OUTDIR=.\Release
INTDIR=.\Release\geom

ALL : "$(OUTDIR)\geom.lib"

CLEAN : 
	-@erase "$(INTDIR)\legoweedge.obj"
	-@erase "$(INTDIR)\legowegedge.obj"
	-@erase "$(INTDIR)\legospline.obj"
	-@erase "$(OUTDIR)\geom.lib"

"$(OUTDIR)" :
    if not exist "$(OUTDIR)/$(NULL)" mkdir "$(OUTDIR)"

"$(INTDIR)" :
    if not exist "$(INTDIR)/$(NULL)" mkdir "$(INTDIR)"

CPP=cl.exe
# ADD BASE CPP /nologo /MT /W3 /GX /Zi /O2 /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /FI"SMRTHEAP.HPP" /D "WIN32" /D "NDEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS" /c
# ADD CPP /nologo /MT /W3 /GX /Zi /O2 /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /FI"SMRTHEAP.HPP" /D "WIN32" /D "NDEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS" /c
CPP_PROJ=/nologo /MT /W3 /GX /Zi /O2 /I "util" /I "LEGO1" /I\
 "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include"\
 /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I\
 "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /FI"SMRTHEAP.HPP"\
 /D "WIN32" /D "NDEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D\
 "ENABLE_DECOMP_ASSERTS" /Fo"$(INTDIR)/" /Fd"$(INTDIR)/" /c
CPP_OBJS=.\Release\geom/
CPP_SBRS=.\.

.c{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.c{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

RSC=rc.exe
# ADD BASE RSC /l 0x409 /d "NDEBUG"
# ADD RSC /l 0x409 /d "NDEBUG"
BSC32=bscmake.exe
# ADD BASE BSC32 /nologo
# ADD BSC32 /nologo
BSC32_FLAGS=/nologo /o"$(OUTDIR)/geom.bsc" 
BSC32_SBRS= \
	
LIB32=link.exe -lib
# ADD BASE LIB32 /nologo
# ADD LIB32 /nologo /out:"Release/geom.lib"
LIB32_FLAGS=/nologo /out:"Release/geom.lib"
LIB32_OBJS= \
	"$(INTDIR)\legoweedge.obj" \
	"$(INTDIR)\legowegedge.obj" \
	"$(INTDIR)\legospline.obj"

"$(OUTDIR)\geom.lib" : "$(OUTDIR)" $(DEF_FILE) $(LIB32_OBJS)
    $(LIB32) @<<
  $(LIB32_FLAGS) $(LIB32_OBJS)
<<

!ELSEIF  "$(CFG)" == "geom - Win32 Debug"

# PROP BASE Use_MFC 0
# PROP BASE Use_Debug_Libraries 1
# PROP BASE Output_Dir "Debug"
# PROP BASE Intermediate_Dir "Debug\geom"
# PROP BASE Target_Dir ""
# PROP Use_MFC 0
# PROP Use_Debug_Libraries 1
# PROP Output_Dir "Debug"
# PROP Intermediate_Dir "Debug\geom"
# PROP Target_Dir ""
OUTDIR=.\Debug
INTDIR=.\Debug\geom

ALL : "$(OUTDIR)\geom.lib"

CLEAN : 
	-@erase "$(INTDIR)\legoweedge.obj"
	-@erase "$(INTDIR)\legowegedge.obj"
	-@erase "$(INTDIR)\legospline.obj"
	-@erase "$(OUTDIR)\geom.lib"

"$(OUTDIR)" :
    if not exist "$(OUTDIR)/$(NULL)" mkdir "$(OUTDIR)"

"$(INTDIR)" :
    if not exist "$(INTDIR)/$(NULL)" mkdir "$(INTDIR)"

CPP=cl.exe
# ADD BASE CPP /nologo /MTd /W3 /Gm /GX /Zi /Od /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /D "WIN32" /D "_DEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS" /c
# ADD CPP /nologo /MTd /W3 /Gm /GX /Zi /Od /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /D "WIN32" /D "_DEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS" /c
CPP_PROJ=/nologo /MTd /W3 /Gm /GX /Zi /Od /I "util" /I "LEGO1" /I\
 "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include"\
 /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I\
 "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /D "WIN32" /D\
 "_DEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS"\
 /Fo"$(INTDIR)/" /Fd"$(INTDIR)/" /c
CPP_OBJS=.\Debug\geom/
CPP_SBRS=.\.

.c{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.c{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

RSC=rc.exe
# ADD BASE RSC /l 0x409 /d "_DEBUG"
# ADD RSC /l 0x409 /d "_DEBUG"
BSC32=bscmake.exe
# ADD BASE BSC32 /nologo
# ADD BSC32 /nologo
BSC32_FLAGS=/nologo /o"$(OUTDIR)/geom.bsc" 
BSC32_SBRS= \
	
LIB32=link.exe -lib
# ADD BASE LIB32 /nologo
# ADD LIB32 /nologo /out:"Debug/geom.lib"
LIB32_FLAGS=/nologo /out:"Debug/geom.lib"
LIB32_OBJS= \
	"$(INTDIR)\legoweedge.obj" \
	"$(INTDIR)\legowegedge.obj" \
	"$(INTDIR)\legospline.obj"

"$(OUTDIR)\geom.lib" : "$(OUTDIR)" $(DEF_FILE) $(LIB32_OBJS)
    $(LIB32) @<<
  $(LIB32_FLAGS) $(LIB32_OBJS)
<<

!ELSEIF  "$(CFG)" == "mxdirectx - Win32 Release"

# PROP BASE Use_MFC 0
# PROP BASE Use_Debug_Libraries 0
# PROP BASE Output_Dir "Release"
# PROP BASE Intermediate_Dir "Release\mxdirectx"
# PROP BASE Target_Dir ""
# PROP Use_MFC 0
# PROP Use_Debug_Libraries 0
# PROP Output_Dir "Release"
# PROP Intermediate_Dir "Release\mxdirectx"
# PROP Target_Dir ""
OUTDIR=.\Release
INTDIR=.\Release\mxdirectx

ALL : "$(OUTDIR)\mxdirectx.lib"

CLEAN : 
	-@erase "$(INTDIR)\mxdirect3d.obj"
	-@erase "$(INTDIR)\mxdirectxinfo.obj"
	-@erase "$(INTDIR)\legodxinfo.obj"
	-@erase "$(INTDIR)\mxdirectdraw.obj"
	-@erase "$(OUTDIR)\mxdirectx.lib"

"$(OUTDIR)" :
    if not exist "$(OUTDIR)/$(NULL)" mkdir "$(OUTDIR)"

"$(INTDIR)" :
    if not exist "$(INTDIR)/$(NULL)" mkdir "$(INTDIR)"

CPP=cl.exe
# ADD BASE CPP /nologo /MT /W3 /GX /Zi /O2 /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /FI"SMRTHEAP.HPP" /D "WIN32" /D "NDEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS" /c
# ADD CPP /nologo /MT /W3 /GX /Zi /O2 /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /FI"SMRTHEAP.HPP" /D "WIN32" /D "NDEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS" /c
CPP_PROJ=/nologo /MT /W3 /GX /Zi /O2 /I "util" /I "LEGO1" /I\
 "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include"\
 /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I\
 "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /FI"SMRTHEAP.HPP"\
 /D "WIN32" /D "NDEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D\
 "ENABLE_DECOMP_ASSERTS" /Fo"$(INTDIR)/" /Fd"$(INTDIR)/" /c
CPP_OBJS=.\Release\mxdirectx/
CPP_SBRS=.\.

.c{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.c{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

RSC=rc.exe
# ADD BASE RSC /l 0x409 /d "NDEBUG"
# ADD RSC /l 0x409 /d "NDEBUG"
BSC32=bscmake.exe
# ADD BASE BSC32 /nologo
# ADD BSC32 /nologo
BSC32_FLAGS=/nologo /o"$(OUTDIR)/mxdirectx.bsc" 
BSC32_SBRS= \
	
LIB32=link.exe -lib
# ADD BASE LIB32 /nologo
# ADD LIB32 /nologo /out:"Release/mxdirectx.lib"
LIB32_FLAGS=/nologo /out:"Release/mxdirectx.lib"
LIB32_OBJS= \
	"$(INTDIR)\mxdirect3d.obj" \
	"$(INTDIR)\mxdirectxinfo.obj" \
	"$(INTDIR)\legodxinfo.obj" \
	"$(INTDIR)\mxdirectdraw.obj"

"$(OUTDIR)\mxdirectx.lib" : "$(OUTDIR)" $(DEF_FILE) $(LIB32_OBJS)
    $(LIB32) @<<
  $(LIB32_FLAGS) $(LIB32_OBJS)
<<

!ELSEIF  "$(CFG)" == "mxdirectx - Win32 Debug"

# PROP BASE Use_MFC 0
# PROP BASE Use_Debug_Libraries 1
# PROP BASE Output_Dir "Debug"
# PROP BASE Intermediate_Dir "Debug\mxdirectx"
# PROP BASE Target_Dir ""
# PROP Use_MFC 0
# PROP Use_Debug_Libraries 1
# PROP Output_Dir "Debug"
# PROP Intermediate_Dir "Debug\mxdirectx"
# PROP Target_Dir ""
OUTDIR=.\Debug
INTDIR=.\Debug\mxdirectx

ALL : "$(OUTDIR)\mxdirectx.lib"

CLEAN : 
	-@erase "$(INTDIR)\mxdirect3d.obj"
	-@erase "$(INTDIR)\mxdirectxinfo.obj"
	-@erase "$(INTDIR)\legodxinfo.obj"
	-@erase "$(INTDIR)\mxdirectdraw.obj"
	-@erase "$(OUTDIR)\mxdirectx.lib"

"$(OUTDIR)" :
    if not exist "$(OUTDIR)/$(NULL)" mkdir "$(OUTDIR)"

"$(INTDIR)" :
    if not exist "$(INTDIR)/$(NULL)" mkdir "$(INTDIR)"

CPP=cl.exe
# ADD BASE CPP /nologo /MTd /W3 /Gm /GX /Zi /Od /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /D "WIN32" /D "_DEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS" /c
# ADD CPP /nologo /MTd /W3 /Gm /GX /Zi /Od /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /D "WIN32" /D "_DEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS" /c
CPP_PROJ=/nologo /MTd /W3 /Gm /GX /Zi /Od /I "util" /I "LEGO1" /I\
 "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include"\
 /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I\
 "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /D "WIN32" /D\
 "_DEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS"\
 /Fo"$(INTDIR)/" /Fd"$(INTDIR)/" /c
CPP_OBJS=.\Debug\mxdirectx/
CPP_SBRS=.\.

.c{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.c{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

RSC=rc.exe
# ADD BASE RSC /l 0x409 /d "_DEBUG"
# ADD RSC /l 0x409 /d "_DEBUG"
BSC32=bscmake.exe
# ADD BASE BSC32 /nologo
# ADD BSC32 /nologo
BSC32_FLAGS=/nologo /o"$(OUTDIR)/mxdirectx.bsc" 
BSC32_SBRS= \
	
LIB32=link.exe -lib
# ADD BASE LIB32 /nologo
# ADD LIB32 /nologo /out:"Debug/mxdirectx.lib"
LIB32_FLAGS=/nologo /out:"Debug/mxdirectx.lib"
LIB32_OBJS= \
	"$(INTDIR)\mxdirect3d.obj" \
	"$(INTDIR)\mxdirectxinfo.obj" \
	"$(INTDIR)\legodxinfo.obj" \
	"$(INTDIR)\mxdirectdraw.obj"

"$(OUTDIR)\mxdirectx.lib" : "$(OUTDIR)" $(DEF_FILE) $(LIB32_OBJS)
    $(LIB32) @<<
  $(LIB32_FLAGS) $(LIB32_OBJS)
<<

!ELSEIF  "$(CFG)" == "anim - Win32 Release"

# PROP BASE Use_MFC 0
# PROP BASE Use_Debug_Libraries 0
# PROP BASE Output_Dir "Release"
# PROP BASE Intermediate_Dir "Release\anim"
# PROP BASE Target_Dir ""
# PROP Use_MFC 0
# PROP Use_Debug_Libraries 0
# PROP Output_Dir "Release"
# PROP Intermediate_Dir "Release\anim"
# PROP Target_Dir ""
OUTDIR=.\Release
INTDIR=.\Release\anim

ALL : "$(OUTDIR)\anim.lib"

CLEAN : 
	-@erase "$(INTDIR)\legoanimscene.obj"
	-@erase "$(INTDIR)\legoanim.obj"
	-@erase "$(OUTDIR)\anim.lib"

"$(OUTDIR)" :
    if not exist "$(OUTDIR)/$(NULL)" mkdir "$(OUTDIR)"

"$(INTDIR)" :
    if not exist "$(INTDIR)/$(NULL)" mkdir "$(INTDIR)"

CPP=cl.exe
# ADD BASE CPP /nologo /MT /W3 /GX /Zi /O2 /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /FI"SMRTHEAP.HPP" /D "WIN32" /D "NDEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS" /c
# ADD CPP /nologo /MT /W3 /GX /Zi /O2 /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /FI"SMRTHEAP.HPP" /D "WIN32" /D "NDEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS" /c
CPP_PROJ=/nologo /MT /W3 /GX /Zi /O2 /I "util" /I "LEGO1" /I\
 "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include"\
 /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I\
 "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /FI"SMRTHEAP.HPP"\
 /D "WIN32" /D "NDEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D\
 "ENABLE_DECOMP_ASSERTS" /Fo"$(INTDIR)/" /Fd"$(INTDIR)/" /c
CPP_OBJS=.\Release\anim/
CPP_SBRS=.\.

.c{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.c{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

RSC=rc.exe
# ADD BASE RSC /l 0x409 /d "NDEBUG"
# ADD RSC /l 0x409 /d "NDEBUG"
BSC32=bscmake.exe
# ADD BASE BSC32 /nologo
# ADD BSC32 /nologo
BSC32_FLAGS=/nologo /o"$(OUTDIR)/anim.bsc" 
BSC32_SBRS= \
	
LIB32=link.exe -lib
# ADD BASE LIB32 /nologo
# ADD LIB32 /nologo /out:"Release/anim.lib"
LIB32_FLAGS=/nologo /out:"Release/anim.lib"
LIB32_OBJS= \
	"$(INTDIR)\legoanimscene.obj" \
	"$(INTDIR)\legoanim.obj"

"$(OUTDIR)\anim.lib" : "$(OUTDIR)" $(DEF_FILE) $(LIB32_OBJS)
    $(LIB32) @<<
  $(LIB32_FLAGS) $(LIB32_OBJS)
<<

!ELSEIF  "$(CFG)" == "anim - Win32 Debug"

# PROP BASE Use_MFC 0
# PROP BASE Use_Debug_Libraries 1
# PROP BASE Output_Dir "Debug"
# PROP BASE Intermediate_Dir "Debug\anim"
# PROP BASE Target_Dir ""
# PROP Use_MFC 0
# PROP Use_Debug_Libraries 1
# PROP Output_Dir "Debug"
# PROP Intermediate_Dir "Debug\anim"
# PROP Target_Dir ""
OUTDIR=.\Debug
INTDIR=.\Debug\anim

ALL : "$(OUTDIR)\anim.lib"

CLEAN : 
	-@erase "$(INTDIR)\legoanimscene.obj"
	-@erase "$(INTDIR)\legoanim.obj"
	-@erase "$(OUTDIR)\anim.lib"

"$(OUTDIR)" :
    if not exist "$(OUTDIR)/$(NULL)" mkdir "$(OUTDIR)"

"$(INTDIR)" :
    if not exist "$(INTDIR)/$(NULL)" mkdir "$(INTDIR)"

CPP=cl.exe
# ADD BASE CPP /nologo /MTd /W3 /Gm /GX /Zi /Od /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /D "WIN32" /D "_DEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS" /c
# ADD CPP /nologo /MTd /W3 /Gm /GX /Zi /Od /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /D "WIN32" /D "_DEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS" /c
CPP_PROJ=/nologo /MTd /W3 /Gm /GX /Zi /Od /I "util" /I "LEGO1" /I\
 "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include"\
 /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I\
 "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /D "WIN32" /D\
 "_DEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS"\
 /Fo"$(INTDIR)/" /Fd"$(INTDIR)/" /c
CPP_OBJS=.\Debug\anim/
CPP_SBRS=.\.

.c{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.c{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

RSC=rc.exe
# ADD BASE RSC /l 0x409 /d "_DEBUG"
# ADD RSC /l 0x409 /d "_DEBUG"
BSC32=bscmake.exe
# ADD BASE BSC32 /nologo
# ADD BSC32 /nologo
BSC32_FLAGS=/nologo /o"$(OUTDIR)/anim.bsc" 
BSC32_SBRS= \
	
LIB32=link.exe -lib
# ADD BASE LIB32 /nologo
# ADD LIB32 /nologo /out:"Debug/anim.lib"
LIB32_FLAGS=/nologo /out:"Debug/anim.lib"
LIB32_OBJS= \
	"$(INTDIR)\legoanimscene.obj" \
	"$(INTDIR)\legoanim.obj"

"$(OUTDIR)\anim.lib" : "$(OUTDIR)" $(DEF_FILE) $(LIB32_OBJS)
    $(LIB32) @<<
  $(LIB32_FLAGS) $(LIB32_OBJS)
<<

!ELSEIF  "$(CFG)" == "shape - Win32 Release"

# PROP BASE Use_MFC 0
# PROP BASE Use_Debug_Libraries 0
# PROP BASE Output_Dir "Release"
# PROP BASE Intermediate_Dir "Release\shape"
# PROP BASE Target_Dir ""
# PROP Use_MFC 0
# PROP Use_Debug_Libraries 0
# PROP Output_Dir "Release"
# PROP Intermediate_Dir "Release\shape"
# PROP Target_Dir ""
OUTDIR=.\Release
INTDIR=.\Release\shape

ALL : "$(OUTDIR)\shape.lib"

CLEAN : 
	-@erase "$(INTDIR)\legobox.obj"
	-@erase "$(INTDIR)\legosphere.obj"
	-@erase "$(INTDIR)\legovertex.obj"
	-@erase "$(INTDIR)\legomesh.obj"
	-@erase "$(INTDIR)\legocolor.obj"
	-@erase "$(OUTDIR)\shape.lib"

"$(OUTDIR)" :
    if not exist "$(OUTDIR)/$(NULL)" mkdir "$(OUTDIR)"

"$(INTDIR)" :
    if not exist "$(INTDIR)/$(NULL)" mkdir "$(INTDIR)"

CPP=cl.exe
# ADD BASE CPP /nologo /MT /W3 /GX /Zi /O2 /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /FI"SMRTHEAP.HPP" /D "WIN32" /D "NDEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS" /c
# ADD CPP /nologo /MT /W3 /GX /Zi /O2 /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /FI"SMRTHEAP.HPP" /D "WIN32" /D "NDEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS" /c
CPP_PROJ=/nologo /MT /W3 /GX /Zi /O2 /I "util" /I "LEGO1" /I\
 "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include"\
 /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I\
 "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /FI"SMRTHEAP.HPP"\
 /D "WIN32" /D "NDEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D\
 "ENABLE_DECOMP_ASSERTS" /Fo"$(INTDIR)/" /Fd"$(INTDIR)/" /c
CPP_OBJS=.\Release\shape/
CPP_SBRS=.\.

.c{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.c{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

RSC=rc.exe
# ADD BASE RSC /l 0x409 /d "NDEBUG"
# ADD RSC /l 0x409 /d "NDEBUG"
BSC32=bscmake.exe
# ADD BASE BSC32 /nologo
# ADD BSC32 /nologo
BSC32_FLAGS=/nologo /o"$(OUTDIR)/shape.bsc" 
BSC32_SBRS= \
	
LIB32=link.exe -lib
# ADD BASE LIB32 /nologo
# ADD LIB32 /nologo /out:"Release/shape.lib"
LIB32_FLAGS=/nologo /out:"Release/shape.lib"
LIB32_OBJS= \
	"$(INTDIR)\legobox.obj" \
	"$(INTDIR)\legosphere.obj" \
	"$(INTDIR)\legovertex.obj" \
	"$(INTDIR)\legomesh.obj" \
	"$(INTDIR)\legocolor.obj"

"$(OUTDIR)\shape.lib" : "$(OUTDIR)" $(DEF_FILE) $(LIB32_OBJS)
    $(LIB32) @<<
  $(LIB32_FLAGS) $(LIB32_OBJS)
<<

!ELSEIF  "$(CFG)" == "shape - Win32 Debug"

# PROP BASE Use_MFC 0
# PROP BASE Use_Debug_Libraries 1
# PROP BASE Output_Dir "Debug"
# PROP BASE Intermediate_Dir "Debug\shape"
# PROP BASE Target_Dir ""
# PROP Use_MFC 0
# PROP Use_Debug_Libraries 1
# PROP Output_Dir "Debug"
# PROP Intermediate_Dir "Debug\shape"
# PROP Target_Dir ""
OUTDIR=.\Debug
INTDIR=.\Debug\shape

ALL : "$(OUTDIR)\shape.lib"

CLEAN : 
	-@erase "$(INTDIR)\legobox.obj"
	-@erase "$(INTDIR)\legosphere.obj"
	-@erase "$(INTDIR)\legovertex.obj"
	-@erase "$(INTDIR)\legomesh.obj"
	-@erase "$(INTDIR)\legocolor.obj"
	-@erase "$(OUTDIR)\shape.lib"

"$(OUTDIR)" :
    if not exist "$(OUTDIR)/$(NULL)" mkdir "$(OUTDIR)"

"$(INTDIR)" :
    if not exist "$(INTDIR)/$(NULL)" mkdir "$(INTDIR)"

CPP=cl.exe
# ADD BASE CPP /nologo /MTd /W3 /Gm /GX /Zi /Od /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /D "WIN32" /D "_DEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS" /c
# ADD CPP /nologo /MTd /W3 /Gm /GX /Zi /Od /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /D "WIN32" /D "_DEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS" /c
CPP_PROJ=/nologo /MTd /W3 /Gm /GX /Zi /Od /I "util" /I "LEGO1" /I\
 "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include"\
 /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I\
 "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /D "WIN32" /D\
 "_DEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS"\
 /Fo"$(INTDIR)/" /Fd"$(INTDIR)/" /c
CPP_OBJS=.\Debug\shape/
CPP_SBRS=.\.

.c{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.c{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

RSC=rc.exe
# ADD BASE RSC /l 0x409 /d "_DEBUG"
# ADD RSC /l 0x409 /d "_DEBUG"
BSC32=bscmake.exe
# ADD BASE BSC32 /nologo
# ADD BSC32 /nologo
BSC32_FLAGS=/nologo /o"$(OUTDIR)/shape.bsc" 
BSC32_SBRS= \
	
LIB32=link.exe -lib
# ADD BASE LIB32 /nologo
# ADD LIB32 /nologo /out:"Debug/shape.lib"
LIB32_FLAGS=/nologo /out:"Debug/shape.lib"
LIB32_OBJS= \
	"$(INTDIR)\legobox.obj" \
	"$(INTDIR)\legosphere.obj" \
	"$(INTDIR)\legovertex.obj" \
	"$(INTDIR)\legomesh.obj" \
	"$(INTDIR)\legocolor.obj"

"$(OUTDIR)\shape.lib" : "$(OUTDIR)" $(DEF_FILE) $(LIB32_OBJS)
    $(LIB32) @<<
  $(LIB32_FLAGS) $(LIB32_OBJS)
<<

!ELSEIF  "$(CFG)" == "tglrl - Win32 Release"

# PROP BASE Use_MFC 0
# PROP BASE Use_Debug_Libraries 0
# PROP BASE Output_Dir "Release"
# PROP BASE Intermediate_Dir "Release\tglrl"
# PROP BASE Target_Dir ""
# PROP Use_MFC 0
# PROP Use_Debug_Libraries 0
# PROP Output_Dir "Release"
# PROP Intermediate_Dir "Release\tglrl"
# PROP Target_Dir ""
OUTDIR=.\Release
INTDIR=.\Release\tglrl

ALL : "$(OUTDIR)\tglrl.lib"

CLEAN : 
	-@erase "$(INTDIR)\tglrl40.obj"
	-@erase "$(OUTDIR)\tglrl.lib"

"$(OUTDIR)" :
    if not exist "$(OUTDIR)/$(NULL)" mkdir "$(OUTDIR)"

"$(INTDIR)" :
    if not exist "$(INTDIR)/$(NULL)" mkdir "$(INTDIR)"

CPP=cl.exe
# ADD BASE CPP /nologo /MT /W3 /GX /Zi /O2 /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /FI"SMRTHEAP.HPP" /D "WIN32" /D "NDEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS" /c
# ADD CPP /nologo /MT /W3 /GX /Zi /O2 /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /FI"SMRTHEAP.HPP" /D "WIN32" /D "NDEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS" /c
CPP_PROJ=/nologo /MT /W3 /GX /Zi /O2 /I "util" /I "LEGO1" /I\
 "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include"\
 /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I\
 "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /FI"SMRTHEAP.HPP"\
 /D "WIN32" /D "NDEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D\
 "ENABLE_DECOMP_ASSERTS" /Fo"$(INTDIR)/" /Fd"$(INTDIR)/" /c
CPP_OBJS=.\Release\tglrl/
CPP_SBRS=.\.

.c{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.c{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

RSC=rc.exe
# ADD BASE RSC /l 0x409 /d "NDEBUG"
# ADD RSC /l 0x409 /d "NDEBUG"
BSC32=bscmake.exe
# ADD BASE BSC32 /nologo
# ADD BSC32 /nologo
BSC32_FLAGS=/nologo /o"$(OUTDIR)/tglrl.bsc" 
BSC32_SBRS= \
	
LIB32=link.exe -lib
# ADD BASE LIB32 /nologo
# ADD LIB32 /nologo /out:"Release/tglrl.lib"
LIB32_FLAGS=/nologo /out:"Release/tglrl.lib"
LIB32_OBJS= \
	"$(INTDIR)\tglrl40.obj"

"$(OUTDIR)\tglrl.lib" : "$(OUTDIR)" $(DEF_FILE) $(LIB32_OBJS)
    $(LIB32) @<<
  $(LIB32_FLAGS) $(LIB32_OBJS)
<<

!ELSEIF  "$(CFG)" == "tglrl - Win32 Debug"

# PROP BASE Use_MFC 0
# PROP BASE Use_Debug_Libraries 1
# PROP BASE Output_Dir "Debug"
# PROP BASE Intermediate_Dir "Debug\tglrl"
# PROP BASE Target_Dir ""
# PROP Use_MFC 0
# PROP Use_Debug_Libraries 1
# PROP Output_Dir "Debug"
# PROP Intermediate_Dir "Debug\tglrl"
# PROP Target_Dir ""
OUTDIR=.\Debug
INTDIR=.\Debug\tglrl

ALL : "$(OUTDIR)\tglrl.lib"

CLEAN : 
	-@erase "$(INTDIR)\tglrl40.obj"
	-@erase "$(OUTDIR)\tglrl.lib"

"$(OUTDIR)" :
    if not exist "$(OUTDIR)/$(NULL)" mkdir "$(OUTDIR)"

"$(INTDIR)" :
    if not exist "$(INTDIR)/$(NULL)" mkdir "$(INTDIR)"

CPP=cl.exe
# ADD BASE CPP /nologo /MTd /W3 /Gm /GX /Zi /Od /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /D "WIN32" /D "_DEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS" /c
# ADD CPP /nologo /MTd /W3 /Gm /GX /Zi /Od /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /D "WIN32" /D "_DEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS" /c
CPP_PROJ=/nologo /MTd /W3 /Gm /GX /Zi /Od /I "util" /I "LEGO1" /I\
 "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include"\
 /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I\
 "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /D "WIN32" /D\
 "_DEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS"\
 /Fo"$(INTDIR)/" /Fd"$(INTDIR)/" /c
CPP_OBJS=.\Debug\tglrl/
CPP_SBRS=.\.

.c{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.c{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

RSC=rc.exe
# ADD BASE RSC /l 0x409 /d "_DEBUG"
# ADD RSC /l 0x409 /d "_DEBUG"
BSC32=bscmake.exe
# ADD BASE BSC32 /nologo
# ADD BSC32 /nologo
BSC32_FLAGS=/nologo /o"$(OUTDIR)/tglrl.bsc" 
BSC32_SBRS= \
	
LIB32=link.exe -lib
# ADD BASE LIB32 /nologo
# ADD LIB32 /nologo /out:"Debug/tglrl.lib"
LIB32_FLAGS=/nologo /out:"Debug/tglrl.lib"
LIB32_OBJS= \
	"$(INTDIR)\tglrl40.obj"

"$(OUTDIR)\tglrl.lib" : "$(OUTDIR)" $(DEF_FILE) $(LIB32_OBJS)
    $(LIB32) @<<
  $(LIB32_FLAGS) $(LIB32_OBJS)
<<

!ELSEIF  "$(CFG)" == "realtime - Win32 Release"

# PROP BASE Use_MFC 0
# PROP BASE Use_Debug_Libraries 0
# PROP BASE Output_Dir "Release"
# PROP BASE Intermediate_Dir "Release\realtime"
# PROP BASE Target_Dir ""
# PROP Use_MFC 0
# PROP Use_Debug_Libraries 0
# PROP Output_Dir "Release"
# PROP Intermediate_Dir "Release\realtime"
# PROP Target_Dir ""
OUTDIR=.\Release
INTDIR=.\Release\realtime

ALL : "$(OUTDIR)\realtime.lib"

CLEAN : 
	-@erase "$(INTDIR)\orientableroi.obj"
	-@erase "$(INTDIR)\realtimeview.obj"
	-@erase "$(OUTDIR)\realtime.lib"

"$(OUTDIR)" :
    if not exist "$(OUTDIR)/$(NULL)" mkdir "$(OUTDIR)"

"$(INTDIR)" :
    if not exist "$(INTDIR)/$(NULL)" mkdir "$(INTDIR)"

CPP=cl.exe
# ADD BASE CPP /nologo /MT /W3 /GX /Zi /O2 /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /FI"SMRTHEAP.HPP" /D "WIN32" /D "NDEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS" /c
# ADD CPP /nologo /MT /W3 /GX /Zi /O2 /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /FI"SMRTHEAP.HPP" /D "WIN32" /D "NDEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS" /c
CPP_PROJ=/nologo /MT /W3 /GX /Zi /O2 /I "util" /I "LEGO1" /I\
 "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include"\
 /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I\
 "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /FI"SMRTHEAP.HPP"\
 /D "WIN32" /D "NDEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D\
 "ENABLE_DECOMP_ASSERTS" /Fo"$(INTDIR)/" /Fd"$(INTDIR)/" /c
CPP_OBJS=.\Release\realtime/
CPP_SBRS=.\.

.c{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.c{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

RSC=rc.exe
# ADD BASE RSC /l 0x409 /d "NDEBUG"
# ADD RSC /l 0x409 /d "NDEBUG"
BSC32=bscmake.exe
# ADD BASE BSC32 /nologo
# ADD BSC32 /nologo
BSC32_FLAGS=/nologo /o"$(OUTDIR)/realtime.bsc" 
BSC32_SBRS= \
	
LIB32=link.exe -lib
# ADD BASE LIB32 /nologo
# ADD LIB32 /nologo /out:"Release/realtime.lib"
LIB32_FLAGS=/nologo /out:"Release/realtime.lib"
LIB32_OBJS= \
	"$(INTDIR)\orientableroi.obj" \
	"$(INTDIR)\realtimeview.obj"

"$(OUTDIR)\realtime.lib" : "$(OUTDIR)" $(DEF_FILE) $(LIB32_OBJS)
    $(LIB32) @<<
  $(LIB32_FLAGS) $(LIB32_OBJS)
<<

!ELSEIF  "$(CFG)" == "realtime - Win32 Debug"

# PROP BASE Use_MFC 0
# PROP BASE Use_Debug_Libraries 1
# PROP BASE Output_Dir "Debug"
# PROP BASE Intermediate_Dir "Debug\realtime"
# PROP BASE Target_Dir ""
# PROP Use_MFC 0
# PROP Use_Debug_Libraries 1
# PROP Output_Dir "Debug"
# PROP Intermediate_Dir "Debug\realtime"
# PROP Target_Dir ""
OUTDIR=.\Debug
INTDIR=.\Debug\realtime

ALL : "$(OUTDIR)\realtime.lib"

CLEAN : 
	-@erase "$(INTDIR)\orientableroi.obj"
	-@erase "$(INTDIR)\realtimeview.obj"
	-@erase "$(OUTDIR)\realtime.lib"

"$(OUTDIR)" :
    if not exist "$(OUTDIR)/$(NULL)" mkdir "$(OUTDIR)"

"$(INTDIR)" :
    if not exist "$(INTDIR)/$(NULL)" mkdir "$(INTDIR)"

CPP=cl.exe
# ADD BASE CPP /nologo /MTd /W3 /Gm /GX /Zi /Od /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /D "WIN32" /D "_DEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS" /c
# ADD CPP /nologo /MTd /W3 /Gm /GX /Zi /Od /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /D "WIN32" /D "_DEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS" /c
CPP_PROJ=/nologo /MTd /W3 /Gm /GX /Zi /Od /I "util" /I "LEGO1" /I\
 "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include"\
 /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I\
 "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /D "WIN32" /D\
 "_DEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS"\
 /Fo"$(INTDIR)/" /Fd"$(INTDIR)/" /c
CPP_OBJS=.\Debug\realtime/
CPP_SBRS=.\.

.c{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.c{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

RSC=rc.exe
# ADD BASE RSC /l 0x409 /d "_DEBUG"
# ADD RSC /l 0x409 /d "_DEBUG"
BSC32=bscmake.exe
# ADD BASE BSC32 /nologo
# ADD BSC32 /nologo
BSC32_FLAGS=/nologo /o"$(OUTDIR)/realtime.bsc" 
BSC32_SBRS= \
	
LIB32=link.exe -lib
# ADD BASE LIB32 /nologo
# ADD LIB32 /nologo /out:"Debug/realtime.lib"
LIB32_FLAGS=/nologo /out:"Debug/realtime.lib"
LIB32_OBJS= \
	"$(INTDIR)\orientableroi.obj" \
	"$(INTDIR)\realtimeview.obj"

"$(OUTDIR)\realtime.lib" : "$(OUTDIR)" $(DEF_FILE) $(LIB32_OBJS)
    $(LIB32) @<<
  $(LIB32_FLAGS) $(LIB32_OBJS)
<<

!ELSEIF  "$(CFG)" == "viewmanager - Win32 Release"

# PROP BASE Use_MFC 0
# PROP BASE Use_Debug_Libraries 0
# PROP BASE Output_Dir "Release"
# PROP BASE Intermediate_Dir "Release\viewmanager"
# PROP BASE Target_Dir ""
# PROP Use_MFC 0
# PROP Use_Debug_Libraries 0
# PROP Output_Dir "Release"
# PROP Intermediate_Dir "Release\viewmanager"
# PROP Target_Dir ""
OUTDIR=.\Release
INTDIR=.\Release\viewmanager

ALL : "$(OUTDIR)\viewmanager.lib"

CLEAN : 
	-@erase "$(INTDIR)\viewmanager.obj"
	-@erase "$(INTDIR)\viewlodlist.obj"
	-@erase "$(OUTDIR)\viewmanager.lib"

"$(OUTDIR)" :
    if not exist "$(OUTDIR)/$(NULL)" mkdir "$(OUTDIR)"

"$(INTDIR)" :
    if not exist "$(INTDIR)/$(NULL)" mkdir "$(INTDIR)"

CPP=cl.exe
# ADD BASE CPP /nologo /MT /W3 /GX /Zi /O2 /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /FI"SMRTHEAP.HPP" /D "WIN32" /D "NDEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS" /c
# ADD CPP /nologo /MT /W3 /GX /Zi /O2 /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /FI"SMRTHEAP.HPP" /D "WIN32" /D "NDEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS" /c
CPP_PROJ=/nologo /MT /W3 /GX /Zi /O2 /I "util" /I "LEGO1" /I\
 "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include"\
 /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I\
 "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /FI"SMRTHEAP.HPP"\
 /D "WIN32" /D "NDEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D\
 "ENABLE_DECOMP_ASSERTS" /Fo"$(INTDIR)/" /Fd"$(INTDIR)/" /c
CPP_OBJS=.\Release\viewmanager/
CPP_SBRS=.\.

.c{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.c{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

RSC=rc.exe
# ADD BASE RSC /l 0x409 /d "NDEBUG"
# ADD RSC /l 0x409 /d "NDEBUG"
BSC32=bscmake.exe
# ADD BASE BSC32 /nologo
# ADD BSC32 /nologo
BSC32_FLAGS=/nologo /o"$(OUTDIR)/viewmanager.bsc" 
BSC32_SBRS= \
	
LIB32=link.exe -lib
# ADD BASE LIB32 /nologo
# ADD LIB32 /nologo /out:"Release/viewmanager.lib"
LIB32_FLAGS=/nologo /out:"Release/viewmanager.lib"
LIB32_OBJS= \
	"$(INTDIR)\viewmanager.obj" \
	"$(INTDIR)\viewlodlist.obj"

"$(OUTDIR)\viewmanager.lib" : "$(OUTDIR)" $(DEF_FILE) $(LIB32_OBJS)
    $(LIB32) @<<
  $(LIB32_FLAGS) $(LIB32_OBJS)
<<

!ELSEIF  "$(CFG)" == "viewmanager - Win32 Debug"

# PROP BASE Use_MFC 0
# PROP BASE Use_Debug_Libraries 1
# PROP BASE Output_Dir "Debug"
# PROP BASE Intermediate_Dir "Debug\viewmanager"
# PROP BASE Target_Dir ""
# PROP Use_MFC 0
# PROP Use_Debug_Libraries 1
# PROP Output_Dir "Debug"
# PROP Intermediate_Dir "Debug\viewmanager"
# PROP Target_Dir ""
OUTDIR=.\Debug
INTDIR=.\Debug\viewmanager

ALL : "$(OUTDIR)\viewmanager.lib"

CLEAN : 
	-@erase "$(INTDIR)\viewmanager.obj"
	-@erase "$(INTDIR)\viewlodlist.obj"
	-@erase "$(OUTDIR)\viewmanager.lib"

"$(OUTDIR)" :
    if not exist "$(OUTDIR)/$(NULL)" mkdir "$(OUTDIR)"

"$(INTDIR)" :
    if not exist "$(INTDIR)/$(NULL)" mkdir "$(INTDIR)"

CPP=cl.exe
# ADD BASE CPP /nologo /MTd /W3 /Gm /GX /Zi /Od /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /D "WIN32" /D "_DEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS" /c
# ADD CPP /nologo /MTd /W3 /Gm /GX /Zi /Od /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /D "WIN32" /D "_DEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS" /c
CPP_PROJ=/nologo /MTd /W3 /Gm /GX /Zi /Od /I "util" /I "LEGO1" /I\
 "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include"\
 /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I\
 "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /D "WIN32" /D\
 "_DEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS"\
 /Fo"$(INTDIR)/" /Fd"$(INTDIR)/" /c
CPP_OBJS=.\Debug\viewmanager/
CPP_SBRS=.\.

.c{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.c{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

RSC=rc.exe
# ADD BASE RSC /l 0x409 /d "_DEBUG"
# ADD RSC /l 0x409 /d "_DEBUG"
BSC32=bscmake.exe
# ADD BASE BSC32 /nologo
# ADD BSC32 /nologo
BSC32_FLAGS=/nologo /o"$(OUTDIR)/viewmanager.bsc" 
BSC32_SBRS= \
	
LIB32=link.exe -lib
# ADD BASE LIB32 /nologo
# ADD LIB32 /nologo /out:"Debug/viewmanager.lib"
LIB32_FLAGS=/nologo /out:"Debug/viewmanager.lib"
LIB32_OBJS= \
	"$(INTDIR)\viewmanager.obj" \
	"$(INTDIR)\viewlodlist.obj"

"$(OUTDIR)\viewmanager.lib" : "$(OUTDIR)" $(DEF_FILE) $(LIB32_OBJS)
    $(LIB32) @<<
  $(LIB32_FLAGS) $(LIB32_OBJS)
<<

!ELSEIF  "$(CFG)" == "roi - Win32 Release"

# PROP BASE Use_MFC 0
# PROP BASE Use_Debug_Libraries 0
# PROP BASE Output_Dir "Release"
# PROP BASE Intermediate_Dir "Release\roi"
# PROP BASE Target_Dir ""
# PROP Use_MFC 0
# PROP Use_Debug_Libraries 0
# PROP Output_Dir "Release"
# PROP Intermediate_Dir "Release\roi"
# PROP Target_Dir ""
OUTDIR=.\Release
INTDIR=.\Release\roi

ALL : "$(OUTDIR)\roi.lib"

CLEAN : 
	-@erase "$(INTDIR)\legoroi.obj"
	-@erase "$(INTDIR)\legolod.obj"
	-@erase "$(OUTDIR)\roi.lib"

"$(OUTDIR)" :
    if not exist "$(OUTDIR)/$(NULL)" mkdir "$(OUTDIR)"

"$(INTDIR)" :
    if not exist "$(INTDIR)/$(NULL)" mkdir "$(INTDIR)"

CPP=cl.exe
# ADD BASE CPP /nologo /MT /W3 /GX /Zi /O2 /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /FI"SMRTHEAP.HPP" /D "WIN32" /D "NDEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS" /c
# ADD CPP /nologo /MT /W3 /GX /Zi /O2 /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /FI"SMRTHEAP.HPP" /D "WIN32" /D "NDEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS" /c
CPP_PROJ=/nologo /MT /W3 /GX /Zi /O2 /I "util" /I "LEGO1" /I\
 "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include"\
 /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I\
 "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /FI"SMRTHEAP.HPP"\
 /D "WIN32" /D "NDEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D\
 "ENABLE_DECOMP_ASSERTS" /Fo"$(INTDIR)/" /Fd"$(INTDIR)/" /c
CPP_OBJS=.\Release\roi/
CPP_SBRS=.\.

.c{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.c{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

RSC=rc.exe
# ADD BASE RSC /l 0x409 /d "NDEBUG"
# ADD RSC /l 0x409 /d "NDEBUG"
BSC32=bscmake.exe
# ADD BASE BSC32 /nologo
# ADD BSC32 /nologo
BSC32_FLAGS=/nologo /o"$(OUTDIR)/roi.bsc" 
BSC32_SBRS= \
	
LIB32=link.exe -lib
# ADD BASE LIB32 /nologo
# ADD LIB32 /nologo /out:"Release/roi.lib"
LIB32_FLAGS=/nologo /out:"Release/roi.lib"
LIB32_OBJS= \
	"$(INTDIR)\legoroi.obj" \
	"$(INTDIR)\legolod.obj"

"$(OUTDIR)\roi.lib" : "$(OUTDIR)" $(DEF_FILE) $(LIB32_OBJS)
    $(LIB32) @<<
  $(LIB32_FLAGS) $(LIB32_OBJS)
<<

!ELSEIF  "$(CFG)" == "roi - Win32 Debug"

# PROP BASE Use_MFC 0
# PROP BASE Use_Debug_Libraries 1
# PROP BASE Output_Dir "Debug"
# PROP BASE Intermediate_Dir "Debug\roi"
# PROP BASE Target_Dir ""
# PROP Use_MFC 0
# PROP Use_Debug_Libraries 1
# PROP Output_Dir "Debug"
# PROP Intermediate_Dir "Debug\roi"
# PROP Target_Dir ""
OUTDIR=.\Debug
INTDIR=.\Debug\roi

ALL : "$(OUTDIR)\roi.lib"

CLEAN : 
	-@erase "$(INTDIR)\legoroi.obj"
	-@erase "$(INTDIR)\legolod.obj"
	-@erase "$(OUTDIR)\roi.lib"

"$(OUTDIR)" :
    if not exist "$(OUTDIR)/$(NULL)" mkdir "$(OUTDIR)"

"$(INTDIR)" :
    if not exist "$(INTDIR)/$(NULL)" mkdir "$(INTDIR)"

CPP=cl.exe
# ADD BASE CPP /nologo /MTd /W3 /Gm /GX /Zi /Od /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /D "WIN32" /D "_DEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS" /c
# ADD CPP /nologo /MTd /W3 /Gm /GX /Zi /Od /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /D "WIN32" /D "_DEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS" /c
CPP_PROJ=/nologo /MTd /W3 /Gm /GX /Zi /Od /I "util" /I "LEGO1" /I\
 "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include"\
 /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I\
 "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /D "WIN32" /D\
 "_DEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS"\
 /Fo"$(INTDIR)/" /Fd"$(INTDIR)/" /c
CPP_OBJS=.\Debug\roi/
CPP_SBRS=.\.

.c{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.c{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

RSC=rc.exe
# ADD BASE RSC /l 0x409 /d "_DEBUG"
# ADD RSC /l 0x409 /d "_DEBUG"
BSC32=bscmake.exe
# ADD BASE BSC32 /nologo
# ADD BSC32 /nologo
BSC32_FLAGS=/nologo /o"$(OUTDIR)/roi.bsc" 
BSC32_SBRS= \
	
LIB32=link.exe -lib
# ADD BASE LIB32 /nologo
# ADD LIB32 /nologo /out:"Debug/roi.lib"
LIB32_FLAGS=/nologo /out:"Debug/roi.lib"
LIB32_OBJS= \
	"$(INTDIR)\legoroi.obj" \
	"$(INTDIR)\legolod.obj"

"$(OUTDIR)\roi.lib" : "$(OUTDIR)" $(DEF_FILE) $(LIB32_OBJS)
    $(LIB32) @<<
  $(LIB32_FLAGS) $(LIB32_OBJS)
<<

!ELSEIF  "$(CFG)" == "3dmanager - Win32 Release"

# PROP BASE Use_MFC 0
# PROP BASE Use_Debug_Libraries 0
# PROP BASE Output_Dir "Release"
# PROP BASE Intermediate_Dir "Release\3dmanager"
# PROP BASE Target_Dir ""
# PROP Use_MFC 0
# PROP Use_Debug_Libraries 0
# PROP Output_Dir "Release"
# PROP Intermediate_Dir "Release\3dmanager"
# PROP Target_Dir ""
OUTDIR=.\Release
INTDIR=.\Release\3dmanager

ALL : "$(OUTDIR)\3dmanager.lib"

CLEAN : 
	-@erase "$(INTDIR)\lego3dview.obj"
	-@erase "$(INTDIR)\lego3dmanager.obj"
	-@erase "$(INTDIR)\legoview1.obj"
	-@erase "$(INTDIR)\tglsurface.obj"
	-@erase "$(OUTDIR)\3dmanager.lib"

"$(OUTDIR)" :
    if not exist "$(OUTDIR)/$(NULL)" mkdir "$(OUTDIR)"

"$(INTDIR)" :
    if not exist "$(INTDIR)/$(NULL)" mkdir "$(INTDIR)"

CPP=cl.exe
# ADD BASE CPP /nologo /MT /W3 /GX /Zi /O2 /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /FI"SMRTHEAP.HPP" /D "WIN32" /D "NDEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS" /c
# ADD CPP /nologo /MT /W3 /GX /Zi /O2 /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /FI"SMRTHEAP.HPP" /D "WIN32" /D "NDEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS" /c
CPP_PROJ=/nologo /MT /W3 /GX /Zi /O2 /I "util" /I "LEGO1" /I\
 "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include"\
 /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I\
 "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /FI"SMRTHEAP.HPP"\
 /D "WIN32" /D "NDEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D\
 "ENABLE_DECOMP_ASSERTS" /Fo"$(INTDIR)/" /Fd"$(INTDIR)/" /c
CPP_OBJS=.\Release\3dmanager/
CPP_SBRS=.\.

.c{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.c{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

RSC=rc.exe
# ADD BASE RSC /l 0x409 /d "NDEBUG"
# ADD RSC /l 0x409 /d "NDEBUG"
BSC32=bscmake.exe
# ADD BASE BSC32 /nologo
# ADD BSC32 /nologo
BSC32_FLAGS=/nologo /o"$(OUTDIR)/3dmanager.bsc" 
BSC32_SBRS= \
	
LIB32=link.exe -lib
# ADD BASE LIB32 /nologo
# ADD LIB32 /nologo /out:"Release/3dmanager.lib"
LIB32_FLAGS=/nologo /out:"Release/3dmanager.lib"
LIB32_OBJS= \
	"$(INTDIR)\lego3dview.obj" \
	"$(INTDIR)\lego3dmanager.obj" \
	"$(INTDIR)\legoview1.obj" \
	"$(INTDIR)\tglsurface.obj"

"$(OUTDIR)\3dmanager.lib" : "$(OUTDIR)" $(DEF_FILE) $(LIB32_OBJS)
    $(LIB32) @<<
  $(LIB32_FLAGS) $(LIB32_OBJS)
<<

!ELSEIF  "$(CFG)" == "3dmanager - Win32 Debug"

# PROP BASE Use_MFC 0
# PROP BASE Use_Debug_Libraries 1
# PROP BASE Output_Dir "Debug"
# PROP BASE Intermediate_Dir "Debug\3dmanager"
# PROP BASE Target_Dir ""
# PROP Use_MFC 0
# PROP Use_Debug_Libraries 1
# PROP Output_Dir "Debug"
# PROP Intermediate_Dir "Debug\3dmanager"
# PROP Target_Dir ""
OUTDIR=.\Debug
INTDIR=.\Debug\3dmanager

ALL : "$(OUTDIR)\3dmanager.lib"

CLEAN : 
	-@erase "$(INTDIR)\lego3dview.obj"
	-@erase "$(INTDIR)\lego3dmanager.obj"
	-@erase "$(INTDIR)\legoview1.obj"
	-@erase "$(INTDIR)\tglsurface.obj"
	-@erase "$(OUTDIR)\3dmanager.lib"

"$(OUTDIR)" :
    if not exist "$(OUTDIR)/$(NULL)" mkdir "$(OUTDIR)"

"$(INTDIR)" :
    if not exist "$(INTDIR)/$(NULL)" mkdir "$(INTDIR)"

CPP=cl.exe
# ADD BASE CPP /nologo /MTd /W3 /Gm /GX /Zi /Od /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /D "WIN32" /D "_DEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS" /c
# ADD CPP /nologo /MTd /W3 /Gm /GX /Zi /Od /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /D "WIN32" /D "_DEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS" /c
CPP_PROJ=/nologo /MTd /W3 /Gm /GX /Zi /Od /I "util" /I "LEGO1" /I\
 "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include"\
 /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I\
 "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /D "WIN32" /D\
 "_DEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS"\
 /Fo"$(INTDIR)/" /Fd"$(INTDIR)/" /c
CPP_OBJS=.\Debug\3dmanager/
CPP_SBRS=.\.

.c{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.c{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

RSC=rc.exe
# ADD BASE RSC /l 0x409 /d "_DEBUG"
# ADD RSC /l 0x409 /d "_DEBUG"
BSC32=bscmake.exe
# ADD BASE BSC32 /nologo
# ADD BSC32 /nologo
BSC32_FLAGS=/nologo /o"$(OUTDIR)/3dmanager.bsc" 
BSC32_SBRS= \
	
LIB32=link.exe -lib
# ADD BASE LIB32 /nologo
# ADD LIB32 /nologo /out:"Debug/3dmanager.lib"
LIB32_FLAGS=/nologo /out:"Debug/3dmanager.lib"
LIB32_OBJS= \
	"$(INTDIR)\lego3dview.obj" \
	"$(INTDIR)\lego3dmanager.obj" \
	"$(INTDIR)\legoview1.obj" \
	"$(INTDIR)\tglsurface.obj"

"$(OUTDIR)\3dmanager.lib" : "$(OUTDIR)" $(DEF_FILE) $(LIB32_OBJS)
    $(LIB32) @<<
  $(LIB32_FLAGS) $(LIB32_OBJS)
<<

!ELSEIF  "$(CFG)" == "omni - Win32 Release"

# PROP BASE Use_MFC 0
# PROP BASE Use_Debug_Libraries 0
# PROP BASE Output_Dir "Release"
# PROP BASE Intermediate_Dir "Release\omni"
# PROP BASE Target_Dir ""
# PROP Use_MFC 0
# PROP Use_Debug_Libraries 0
# PROP Output_Dir "Release"
# PROP Intermediate_Dir "Release\omni"
# PROP Target_Dir ""
OUTDIR=.\Release
INTDIR=.\Release\omni

ALL : "$(OUTDIR)\omni.lib"

CLEAN : 
	-@erase "$(INTDIR)\mxnotificationmanager.obj"
	-@erase "$(INTDIR)\mxdebug.obj"
	-@erase "$(INTDIR)\mxmisc.obj"
	-@erase "$(INTDIR)\mxatom.obj"
	-@erase "$(INTDIR)\mxdsaction.obj"
	-@erase "$(INTDIR)\mxtimer.obj"
	-@erase "$(INTDIR)\mxcore.obj"
	-@erase "$(INTDIR)\mxstring.obj"
	-@erase "$(INTDIR)\mxsoundmanager.obj"
	-@erase "$(INTDIR)\mxmain.obj"
	-@erase "$(INTDIR)\mxactionnotificationparam.obj"
	-@erase "$(INTDIR)\mxobjectfactory.obj"
	-@erase "$(INTDIR)\mxsoundpresenter.obj"
	-@erase "$(INTDIR)\mxwavepresenter.obj"
	-@erase "$(INTDIR)\mxvideopresenter.obj"
	-@erase "$(INTDIR)\mxflcpresenter.obj"
	-@erase "$(INTDIR)\mxsmkpresenter.obj"
	-@erase "$(INTDIR)\mxloopingflcpresenter.obj"
	-@erase "$(INTDIR)\mxloopingsmkpresenter.obj"
	-@erase "$(INTDIR)\mxpresenter.obj"
	-@erase "$(INTDIR)\mxmediapresenter.obj"
	-@erase "$(INTDIR)\mxcompositepresenter.obj"
	-@erase "$(INTDIR)\mxcriticalsection.obj"
	-@erase "$(INTDIR)\define.obj"
	-@erase "$(INTDIR)\mxutilities.obj"
	-@erase "$(INTDIR)\mxvariabletable.obj"
	-@erase "$(INTDIR)\mxdssubscriber.obj"
	-@erase "$(INTDIR)\mxpresentationmanager.obj"
	-@erase "$(INTDIR)\mxticklethread.obj"
	-@erase "$(INTDIR)\mxaudiomanager.obj"
	-@erase "$(INTDIR)\mxautolock.obj"
	-@erase "$(INTDIR)\mxstreamer.obj"
	-@erase "$(INTDIR)\mxstillpresenter.obj"
	-@erase "$(INTDIR)\mxdisplaysurface.obj"
	-@erase "$(INTDIR)\mxbitmap.obj"
	-@erase "$(INTDIR)\flic.obj"
	-@erase "$(INTDIR)\mxticklemanager.obj"
	-@erase "$(INTDIR)\mxdschunk.obj"
	-@erase "$(INTDIR)\mxvideomanager.obj"
	-@erase "$(INTDIR)\mxvideoparamflags.obj"
	-@erase "$(INTDIR)\mxvideoparam.obj"
	-@erase "$(INTDIR)\mxpalette.obj"
	-@erase "$(INTDIR)\mxthread.obj"
	-@erase "$(INTDIR)\mxdsobject.obj"
	-@erase "$(INTDIR)\mxeventmanager.obj"
	-@erase "$(INTDIR)\mxmusicmanager.obj"
	-@erase "$(INTDIR)\mxstreamcontroller.obj"
	-@erase "$(INTDIR)\mxmusicpresenter.obj"
	-@erase "$(INTDIR)\mxmidipresenter.obj"
	-@erase "$(INTDIR)\mxloopingmidipresenter.obj"
	-@erase "$(INTDIR)\mxeventpresenter.obj"
	-@erase "$(INTDIR)\mxstreamchunk.obj"
	-@erase "$(INTDIR)\mxregion.obj"
	-@erase "$(INTDIR)\mxsmk.obj"
	-@erase "$(INTDIR)\mxramstreamcontroller.obj"
	-@erase "$(INTDIR)\mxdsbuffer.obj"
	-@erase "$(INTDIR)\mxdiskstreamcontroller.obj"
	-@erase "$(INTDIR)\mxsemaphore.obj"
	-@erase "$(INTDIR)\mxdsobjectaction.obj"
	-@erase "$(INTDIR)\mxdsmediaaction.obj"
	-@erase "$(INTDIR)\mxdsanim.obj"
	-@erase "$(INTDIR)\mxdssound.obj"
	-@erase "$(INTDIR)\mxdsevent.obj"
	-@erase "$(INTDIR)\mxdsstill.obj"
	-@erase "$(INTDIR)\mxdsmultiaction.obj"
	-@erase "$(INTDIR)\mxdsserialaction.obj"
	-@erase "$(INTDIR)\mxdsparallelaction.obj"
	-@erase "$(INTDIR)\mxdsselectaction.obj"
	-@erase "$(INTDIR)\mxdsfile.obj"
	-@erase "$(INTDIR)\mxio.obj"
	-@erase "$(INTDIR)\mxdsstreamingaction.obj"
	-@erase "$(OUTDIR)\omni.lib"

"$(OUTDIR)" :
    if not exist "$(OUTDIR)/$(NULL)" mkdir "$(OUTDIR)"

"$(INTDIR)" :
    if not exist "$(INTDIR)/$(NULL)" mkdir "$(INTDIR)"

CPP=cl.exe
# ADD BASE CPP /nologo /MT /W3 /GX /Zi /O2 /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /FI"SMRTHEAP.HPP" /D "WIN32" /D "NDEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS" /c
# ADD CPP /nologo /MT /W3 /GX /Zi /O2 /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /FI"SMRTHEAP.HPP" /D "WIN32" /D "NDEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS" /c
CPP_PROJ=/nologo /MT /W3 /GX /Zi /O2 /I "util" /I "LEGO1" /I\
 "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include"\
 /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I\
 "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /FI"SMRTHEAP.HPP"\
 /D "WIN32" /D "NDEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D\
 "ENABLE_DECOMP_ASSERTS" /Fo"$(INTDIR)/" /Fd"$(INTDIR)/" /c
CPP_OBJS=.\Release\omni/
CPP_SBRS=.\.

.c{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.c{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

RSC=rc.exe
# ADD BASE RSC /l 0x409 /d "NDEBUG"
# ADD RSC /l 0x409 /d "NDEBUG"
BSC32=bscmake.exe
# ADD BASE BSC32 /nologo
# ADD BSC32 /nologo
BSC32_FLAGS=/nologo /o"$(OUTDIR)/omni.bsc" 
BSC32_SBRS= \
	
LIB32=link.exe -lib
# ADD BASE LIB32 /nologo
# ADD LIB32 /nologo /out:"Release/omni.lib"
LIB32_FLAGS=/nologo /out:"Release/omni.lib"
LIB32_OBJS= \
	"$(INTDIR)\mxnotificationmanager.obj" \
	"$(INTDIR)\mxdebug.obj" \
	"$(INTDIR)\mxmisc.obj" \
	"$(INTDIR)\mxatom.obj" \
	"$(INTDIR)\mxdsaction.obj" \
	"$(INTDIR)\mxtimer.obj" \
	"$(INTDIR)\mxcore.obj" \
	"$(INTDIR)\mxstring.obj" \
	"$(INTDIR)\mxsoundmanager.obj" \
	"$(INTDIR)\mxmain.obj" \
	"$(INTDIR)\mxactionnotificationparam.obj" \
	"$(INTDIR)\mxobjectfactory.obj" \
	"$(INTDIR)\mxsoundpresenter.obj" \
	"$(INTDIR)\mxwavepresenter.obj" \
	"$(INTDIR)\mxvideopresenter.obj" \
	"$(INTDIR)\mxflcpresenter.obj" \
	"$(INTDIR)\mxsmkpresenter.obj" \
	"$(INTDIR)\mxloopingflcpresenter.obj" \
	"$(INTDIR)\mxloopingsmkpresenter.obj" \
	"$(INTDIR)\mxpresenter.obj" \
	"$(INTDIR)\mxmediapresenter.obj" \
	"$(INTDIR)\mxcompositepresenter.obj" \
	"$(INTDIR)\mxcriticalsection.obj" \
	"$(INTDIR)\define.obj" \
	"$(INTDIR)\mxutilities.obj" \
	"$(INTDIR)\mxvariabletable.obj" \
	"$(INTDIR)\mxdssubscriber.obj" \
	"$(INTDIR)\mxpresentationmanager.obj" \
	"$(INTDIR)\mxticklethread.obj" \
	"$(INTDIR)\mxaudiomanager.obj" \
	"$(INTDIR)\mxautolock.obj" \
	"$(INTDIR)\mxstreamer.obj" \
	"$(INTDIR)\mxstillpresenter.obj" \
	"$(INTDIR)\mxdisplaysurface.obj" \
	"$(INTDIR)\mxbitmap.obj" \
	"$(INTDIR)\flic.obj" \
	"$(INTDIR)\mxticklemanager.obj" \
	"$(INTDIR)\mxdschunk.obj" \
	"$(INTDIR)\mxvideomanager.obj" \
	"$(INTDIR)\mxvideoparamflags.obj" \
	"$(INTDIR)\mxvideoparam.obj" \
	"$(INTDIR)\mxpalette.obj" \
	"$(INTDIR)\mxthread.obj" \
	"$(INTDIR)\mxdsobject.obj" \
	"$(INTDIR)\mxeventmanager.obj" \
	"$(INTDIR)\mxmusicmanager.obj" \
	"$(INTDIR)\mxstreamcontroller.obj" \
	"$(INTDIR)\mxmusicpresenter.obj" \
	"$(INTDIR)\mxmidipresenter.obj" \
	"$(INTDIR)\mxloopingmidipresenter.obj" \
	"$(INTDIR)\mxeventpresenter.obj" \
	"$(INTDIR)\mxstreamchunk.obj" \
	"$(INTDIR)\mxregion.obj" \
	"$(INTDIR)\mxsmk.obj" \
	"$(INTDIR)\mxramstreamcontroller.obj" \
	"$(INTDIR)\mxdsbuffer.obj" \
	"$(INTDIR)\mxdiskstreamcontroller.obj" \
	"$(INTDIR)\mxsemaphore.obj" \
	"$(INTDIR)\mxdsobjectaction.obj" \
	"$(INTDIR)\mxdsmediaaction.obj" \
	"$(INTDIR)\mxdsanim.obj" \
	"$(INTDIR)\mxdssound.obj" \
	"$(INTDIR)\mxdsevent.obj" \
	"$(INTDIR)\mxdsstill.obj" \
	"$(INTDIR)\mxdsmultiaction.obj" \
	"$(INTDIR)\mxdsserialaction.obj" \
	"$(INTDIR)\mxdsparallelaction.obj" \
	"$(INTDIR)\mxdsselectaction.obj" \
	"$(INTDIR)\mxdsfile.obj" \
	"$(INTDIR)\mxio.obj" \
	"$(INTDIR)\mxdsstreamingaction.obj"

"$(OUTDIR)\omni.lib" : "$(OUTDIR)" $(DEF_FILE) $(LIB32_OBJS)
    $(LIB32) @<<
  $(LIB32_FLAGS) $(LIB32_OBJS)
<<

!ELSEIF  "$(CFG)" == "omni - Win32 Debug"

# PROP BASE Use_MFC 0
# PROP BASE Use_Debug_Libraries 1
# PROP BASE Output_Dir "Debug"
# PROP BASE Intermediate_Dir "Debug\omni"
# PROP BASE Target_Dir ""
# PROP Use_MFC 0
# PROP Use_Debug_Libraries 1
# PROP Output_Dir "Debug"
# PROP Intermediate_Dir "Debug\omni"
# PROP Target_Dir ""
OUTDIR=.\Debug
INTDIR=.\Debug\omni

ALL : "$(OUTDIR)\omni.lib"

CLEAN : 
	-@erase "$(INTDIR)\mxnotificationmanager.obj"
	-@erase "$(INTDIR)\mxdebug.obj"
	-@erase "$(INTDIR)\mxmisc.obj"
	-@erase "$(INTDIR)\mxatom.obj"
	-@erase "$(INTDIR)\mxdsaction.obj"
	-@erase "$(INTDIR)\mxtimer.obj"
	-@erase "$(INTDIR)\mxcore.obj"
	-@erase "$(INTDIR)\mxstring.obj"
	-@erase "$(INTDIR)\mxsoundmanager.obj"
	-@erase "$(INTDIR)\mxmain.obj"
	-@erase "$(INTDIR)\mxactionnotificationparam.obj"
	-@erase "$(INTDIR)\mxobjectfactory.obj"
	-@erase "$(INTDIR)\mxsoundpresenter.obj"
	-@erase "$(INTDIR)\mxwavepresenter.obj"
	-@erase "$(INTDIR)\mxvideopresenter.obj"
	-@erase "$(INTDIR)\mxflcpresenter.obj"
	-@erase "$(INTDIR)\mxsmkpresenter.obj"
	-@erase "$(INTDIR)\mxloopingflcpresenter.obj"
	-@erase "$(INTDIR)\mxloopingsmkpresenter.obj"
	-@erase "$(INTDIR)\mxpresenter.obj"
	-@erase "$(INTDIR)\mxmediapresenter.obj"
	-@erase "$(INTDIR)\mxcompositepresenter.obj"
	-@erase "$(INTDIR)\mxcriticalsection.obj"
	-@erase "$(INTDIR)\define.obj"
	-@erase "$(INTDIR)\mxutilities.obj"
	-@erase "$(INTDIR)\mxvariabletable.obj"
	-@erase "$(INTDIR)\mxdssubscriber.obj"
	-@erase "$(INTDIR)\mxpresentationmanager.obj"
	-@erase "$(INTDIR)\mxticklethread.obj"
	-@erase "$(INTDIR)\mxaudiomanager.obj"
	-@erase "$(INTDIR)\mxautolock.obj"
	-@erase "$(INTDIR)\mxstreamer.obj"
	-@erase "$(INTDIR)\mxstillpresenter.obj"
	-@erase "$(INTDIR)\mxdisplaysurface.obj"
	-@erase "$(INTDIR)\mxbitmap.obj"
	-@erase "$(INTDIR)\flic.obj"
	-@erase "$(INTDIR)\mxticklemanager.obj"
	-@erase "$(INTDIR)\mxdschunk.obj"
	-@erase "$(INTDIR)\mxvideomanager.obj"
	-@erase "$(INTDIR)\mxvideoparamflags.obj"
	-@erase "$(INTDIR)\mxvideoparam.obj"
	-@erase "$(INTDIR)\mxpalette.obj"
	-@erase "$(INTDIR)\mxthread.obj"
	-@erase "$(INTDIR)\mxdsobject.obj"
	-@erase "$(INTDIR)\mxeventmanager.obj"
	-@erase "$(INTDIR)\mxmusicmanager.obj"
	-@erase "$(INTDIR)\mxstreamcontroller.obj"
	-@erase "$(INTDIR)\mxmusicpresenter.obj"
	-@erase "$(INTDIR)\mxmidipresenter.obj"
	-@erase "$(INTDIR)\mxloopingmidipresenter.obj"
	-@erase "$(INTDIR)\mxeventpresenter.obj"
	-@erase "$(INTDIR)\mxstreamchunk.obj"
	-@erase "$(INTDIR)\mxregion.obj"
	-@erase "$(INTDIR)\mxsmk.obj"
	-@erase "$(INTDIR)\mxramstreamcontroller.obj"
	-@erase "$(INTDIR)\mxdsbuffer.obj"
	-@erase "$(INTDIR)\mxdiskstreamcontroller.obj"
	-@erase "$(INTDIR)\mxsemaphore.obj"
	-@erase "$(INTDIR)\mxdsobjectaction.obj"
	-@erase "$(INTDIR)\mxdsmediaaction.obj"
	-@erase "$(INTDIR)\mxdsanim.obj"
	-@erase "$(INTDIR)\mxdssound.obj"
	-@erase "$(INTDIR)\mxdsevent.obj"
	-@erase "$(INTDIR)\mxdsstill.obj"
	-@erase "$(INTDIR)\mxdsmultiaction.obj"
	-@erase "$(INTDIR)\mxdsserialaction.obj"
	-@erase "$(INTDIR)\mxdsparallelaction.obj"
	-@erase "$(INTDIR)\mxdsselectaction.obj"
	-@erase "$(INTDIR)\mxdsfile.obj"
	-@erase "$(INTDIR)\mxio.obj"
	-@erase "$(INTDIR)\mxdsstreamingaction.obj"
	-@erase "$(OUTDIR)\omni.lib"

"$(OUTDIR)" :
    if not exist "$(OUTDIR)/$(NULL)" mkdir "$(OUTDIR)"

"$(INTDIR)" :
    if not exist "$(INTDIR)/$(NULL)" mkdir "$(INTDIR)"

CPP=cl.exe
# ADD BASE CPP /nologo /MTd /W3 /Gm /GX /Zi /Od /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /D "WIN32" /D "_DEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS" /c
# ADD CPP /nologo /MTd /W3 /Gm /GX /Zi /Od /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /D "WIN32" /D "_DEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS" /c
CPP_PROJ=/nologo /MTd /W3 /Gm /GX /Zi /Od /I "util" /I "LEGO1" /I\
 "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include"\
 /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I\
 "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /D "WIN32" /D\
 "_DEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS"\
 /Fo"$(INTDIR)/" /Fd"$(INTDIR)/" /c
CPP_OBJS=.\Debug\omni/
CPP_SBRS=.\.

.c{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.c{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

RSC=rc.exe
# ADD BASE RSC /l 0x409 /d "_DEBUG"
# ADD RSC /l 0x409 /d "_DEBUG"
BSC32=bscmake.exe
# ADD BASE BSC32 /nologo
# ADD BSC32 /nologo
BSC32_FLAGS=/nologo /o"$(OUTDIR)/omni.bsc" 
BSC32_SBRS= \
	
LIB32=link.exe -lib
# ADD BASE LIB32 /nologo
# ADD LIB32 /nologo /out:"Debug/omni.lib"
LIB32_FLAGS=/nologo /out:"Debug/omni.lib"
LIB32_OBJS= \
	"$(INTDIR)\mxnotificationmanager.obj" \
	"$(INTDIR)\mxdebug.obj" \
	"$(INTDIR)\mxmisc.obj" \
	"$(INTDIR)\mxatom.obj" \
	"$(INTDIR)\mxdsaction.obj" \
	"$(INTDIR)\mxtimer.obj" \
	"$(INTDIR)\mxcore.obj" \
	"$(INTDIR)\mxstring.obj" \
	"$(INTDIR)\mxsoundmanager.obj" \
	"$(INTDIR)\mxmain.obj" \
	"$(INTDIR)\mxactionnotificationparam.obj" \
	"$(INTDIR)\mxobjectfactory.obj" \
	"$(INTDIR)\mxsoundpresenter.obj" \
	"$(INTDIR)\mxwavepresenter.obj" \
	"$(INTDIR)\mxvideopresenter.obj" \
	"$(INTDIR)\mxflcpresenter.obj" \
	"$(INTDIR)\mxsmkpresenter.obj" \
	"$(INTDIR)\mxloopingflcpresenter.obj" \
	"$(INTDIR)\mxloopingsmkpresenter.obj" \
	"$(INTDIR)\mxpresenter.obj" \
	"$(INTDIR)\mxmediapresenter.obj" \
	"$(INTDIR)\mxcompositepresenter.obj" \
	"$(INTDIR)\mxcriticalsection.obj" \
	"$(INTDIR)\define.obj" \
	"$(INTDIR)\mxutilities.obj" \
	"$(INTDIR)\mxvariabletable.obj" \
	"$(INTDIR)\mxdssubscriber.obj" \
	"$(INTDIR)\mxpresentationmanager.obj" \
	"$(INTDIR)\mxticklethread.obj" \
	"$(INTDIR)\mxaudiomanager.obj" \
	"$(INTDIR)\mxautolock.obj" \
	"$(INTDIR)\mxstreamer.obj" \
	"$(INTDIR)\mxstillpresenter.obj" \
	"$(INTDIR)\mxdisplaysurface.obj" \
	"$(INTDIR)\mxbitmap.obj" \
	"$(INTDIR)\flic.obj" \
	"$(INTDIR)\mxticklemanager.obj" \
	"$(INTDIR)\mxdschunk.obj" \
	"$(INTDIR)\mxvideomanager.obj" \
	"$(INTDIR)\mxvideoparamflags.obj" \
	"$(INTDIR)\mxvideoparam.obj" \
	"$(INTDIR)\mxpalette.obj" \
	"$(INTDIR)\mxthread.obj" \
	"$(INTDIR)\mxdsobject.obj" \
	"$(INTDIR)\mxeventmanager.obj" \
	"$(INTDIR)\mxmusicmanager.obj" \
	"$(INTDIR)\mxstreamcontroller.obj" \
	"$(INTDIR)\mxmusicpresenter.obj" \
	"$(INTDIR)\mxmidipresenter.obj" \
	"$(INTDIR)\mxloopingmidipresenter.obj" \
	"$(INTDIR)\mxeventpresenter.obj" \
	"$(INTDIR)\mxstreamchunk.obj" \
	"$(INTDIR)\mxregion.obj" \
	"$(INTDIR)\mxsmk.obj" \
	"$(INTDIR)\mxramstreamcontroller.obj" \
	"$(INTDIR)\mxdsbuffer.obj" \
	"$(INTDIR)\mxdiskstreamcontroller.obj" \
	"$(INTDIR)\mxsemaphore.obj" \
	"$(INTDIR)\mxdsobjectaction.obj" \
	"$(INTDIR)\mxdsmediaaction.obj" \
	"$(INTDIR)\mxdsanim.obj" \
	"$(INTDIR)\mxdssound.obj" \
	"$(INTDIR)\mxdsevent.obj" \
	"$(INTDIR)\mxdsstill.obj" \
	"$(INTDIR)\mxdsmultiaction.obj" \
	"$(INTDIR)\mxdsserialaction.obj" \
	"$(INTDIR)\mxdsparallelaction.obj" \
	"$(INTDIR)\mxdsselectaction.obj" \
	"$(INTDIR)\mxdsfile.obj" \
	"$(INTDIR)\mxio.obj" \
	"$(INTDIR)\mxdsstreamingaction.obj"

"$(OUTDIR)\omni.lib" : "$(OUTDIR)" $(DEF_FILE) $(LIB32_OBJS)
    $(LIB32) @<<
  $(LIB32_FLAGS) $(LIB32_OBJS)
<<

!ELSEIF  "$(CFG)" == "streamprovider - Win32 Release"

# PROP BASE Use_MFC 0
# PROP BASE Use_Debug_Libraries 0
# PROP BASE Output_Dir "Release"
# PROP BASE Intermediate_Dir "Release\streamprovider"
# PROP BASE Target_Dir ""
# PROP Use_MFC 0
# PROP Use_Debug_Libraries 0
# PROP Output_Dir "Release"
# PROP Intermediate_Dir "Release\streamprovider"
# PROP Target_Dir ""
OUTDIR=.\Release
INTDIR=.\Release\streamprovider

ALL : "$(OUTDIR)\streamprovider.lib"

CLEAN : 
	-@erase "$(INTDIR)\mxramstreamprovider.obj"
	-@erase "$(INTDIR)\mxdiskstreamprovider.obj"
	-@erase "$(OUTDIR)\streamprovider.lib"

"$(OUTDIR)" :
    if not exist "$(OUTDIR)/$(NULL)" mkdir "$(OUTDIR)"

"$(INTDIR)" :
    if not exist "$(INTDIR)/$(NULL)" mkdir "$(INTDIR)"

CPP=cl.exe
# ADD BASE CPP /nologo /MT /W3 /GX /Zi /O2 /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /FI"SMRTHEAP.HPP" /D "WIN32" /D "NDEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS" /c
# ADD CPP /nologo /MT /W3 /GX /Zi /O2 /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /FI"SMRTHEAP.HPP" /D "WIN32" /D "NDEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS" /c
CPP_PROJ=/nologo /MT /W3 /GX /Zi /O2 /I "util" /I "LEGO1" /I\
 "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include"\
 /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I\
 "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /FI"SMRTHEAP.HPP"\
 /D "WIN32" /D "NDEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D\
 "ENABLE_DECOMP_ASSERTS" /Fo"$(INTDIR)/" /Fd"$(INTDIR)/" /c
CPP_OBJS=.\Release\streamprovider/
CPP_SBRS=.\.

.c{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.c{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

RSC=rc.exe
# ADD BASE RSC /l 0x409 /d "NDEBUG"
# ADD RSC /l 0x409 /d "NDEBUG"
BSC32=bscmake.exe
# ADD BASE BSC32 /nologo
# ADD BSC32 /nologo
BSC32_FLAGS=/nologo /o"$(OUTDIR)/streamprovider.bsc" 
BSC32_SBRS= \
	
LIB32=link.exe -lib
# ADD BASE LIB32 /nologo
# ADD LIB32 /nologo /out:"Release/streamprovider.lib"
LIB32_FLAGS=/nologo /out:"Release/streamprovider.lib"
LIB32_OBJS= \
	"$(INTDIR)\mxramstreamprovider.obj" \
	"$(INTDIR)\mxdiskstreamprovider.obj"

"$(OUTDIR)\streamprovider.lib" : "$(OUTDIR)" $(DEF_FILE) $(LIB32_OBJS)
    $(LIB32) @<<
  $(LIB32_FLAGS) $(LIB32_OBJS)
<<

!ELSEIF  "$(CFG)" == "streamprovider - Win32 Debug"

# PROP BASE Use_MFC 0
# PROP BASE Use_Debug_Libraries 1
# PROP BASE Output_Dir "Debug"
# PROP BASE Intermediate_Dir "Debug\streamprovider"
# PROP BASE Target_Dir ""
# PROP Use_MFC 0
# PROP Use_Debug_Libraries 1
# PROP Output_Dir "Debug"
# PROP Intermediate_Dir "Debug\streamprovider"
# PROP Target_Dir ""
OUTDIR=.\Debug
INTDIR=.\Debug\streamprovider

ALL : "$(OUTDIR)\streamprovider.lib"

CLEAN : 
	-@erase "$(INTDIR)\mxramstreamprovider.obj"
	-@erase "$(INTDIR)\mxdiskstreamprovider.obj"
	-@erase "$(OUTDIR)\streamprovider.lib"

"$(OUTDIR)" :
    if not exist "$(OUTDIR)/$(NULL)" mkdir "$(OUTDIR)"

"$(INTDIR)" :
    if not exist "$(INTDIR)/$(NULL)" mkdir "$(INTDIR)"

CPP=cl.exe
# ADD BASE CPP /nologo /MTd /W3 /Gm /GX /Zi /Od /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /D "WIN32" /D "_DEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS" /c
# ADD CPP /nologo /MTd /W3 /Gm /GX /Zi /Od /I "util" /I "LEGO1" /I "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include" /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /D "WIN32" /D "_DEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS" /c
CPP_PROJ=/nologo /MTd /W3 /Gm /GX /Zi /Od /I "util" /I "LEGO1" /I\
 "LEGO1\omni\include" /I "LEGO1\lego\sources" /I "LEGO1\lego\legoomni\include"\
 /I "LEGO1\lego\legoomni\include\actions" /I "3rdparty\smartheap" /I\
 "3rdparty\smacker" /I "3rdparty\vec" /I "3rdparty\dx5\inc" /D "WIN32" /D\
 "_DEBUG" /D "_WINDOWS" /D "DIRECTX5_SDK" /D "ENABLE_DECOMP_ASSERTS"\
 /Fo"$(INTDIR)/" /Fd"$(INTDIR)/" /c
CPP_OBJS=.\Debug\streamprovider/
CPP_SBRS=.\.

.c{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_OBJS)}.obj:
   $(CPP) $(CPP_PROJ) $<  

.c{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cpp{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

.cxx{$(CPP_SBRS)}.sbr:
   $(CPP) $(CPP_PROJ) $<  

RSC=rc.exe
# ADD BASE RSC /l 0x409 /d "_DEBUG"
# ADD RSC /l 0x409 /d "_DEBUG"
BSC32=bscmake.exe
# ADD BASE BSC32 /nologo
# ADD BSC32 /nologo
BSC32_FLAGS=/nologo /o"$(OUTDIR)/streamprovider.bsc" 
BSC32_SBRS= \
	
LIB32=link.exe -lib
# ADD BASE LIB32 /nologo
# ADD LIB32 /nologo /out:"Debug/streamprovider.lib"
LIB32_FLAGS=/nologo /out:"Debug/streamprovider.lib"
LIB32_OBJS= \
	"$(INTDIR)\mxramstreamprovider.obj" \
	"$(INTDIR)\mxdiskstreamprovider.obj"

"$(OUTDIR)\streamprovider.lib" : "$(OUTDIR)" $(DEF_FILE) $(LIB32_OBJS)
    $(LIB32) @<<
  $(LIB32_FLAGS) $(LIB32_OBJS)
<<

!ENDIF 

################################################################################
# Begin Target

# Name "ISLE - Win32 Release"
# Name "ISLE - Win32 Debug"

!IF  "$(CFG)" == "ISLE - Win32 Release"

!ELSEIF  "$(CFG)" == "ISLE - Win32 Debug"

!ENDIF 

################################################################################
# Begin Source File

SOURCE=.\ISLE\res\isle.rc

!IF  "$(CFG)" == "ISLE - Win32 Release"


"$(INTDIR)\isle.res" : $(SOURCE) "$(INTDIR)"
   $(RSC) /l 0x409 /fo"$(INTDIR)/isle.res" /i "ISLE\res" /d "NDEBUG" $(SOURCE)


!ELSEIF  "$(CFG)" == "ISLE - Win32 Debug"


"$(INTDIR)\isle.res" : $(SOURCE) "$(INTDIR)"
   $(RSC) /l 0x409 /fo"$(INTDIR)/isle.res" /i "ISLE\res" /d "_DEBUG" $(SOURCE)


!ENDIF 

# End Source File
################################################################################
# Begin Source File

SOURCE=.\ISLE\isleapp.cpp

"$(INTDIR)\isleapp.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Project Dependency

# Project_Dep_Name "LEGO1"

!IF  "$(CFG)" == "ISLE - Win32 Release"

"LEGO1 - Win32 Release" : 
   $(MAKE) /$(MAKEFLAGS) /F ".\isle.mak" CFG="LEGO1 - Win32 Release" 

!ELSEIF  "$(CFG)" == "ISLE - Win32 Debug"

"LEGO1 - Win32 Debug" : 
   $(MAKE) /$(MAKEFLAGS) /F ".\isle.mak" CFG="LEGO1 - Win32 Debug" 

!ENDIF 

# End Project Dependency
# End Target
################################################################################
# Begin Target

# Name "CONFIG - Win32 Release"
# Name "CONFIG - Win32 Debug"

!IF  "$(CFG)" == "CONFIG - Win32 Release"

!ELSEIF  "$(CFG)" == "CONFIG - Win32 Debug"

!ENDIF 

################################################################################
# Begin Source File

SOURCE=.\LEGO1\mxdirectx\mxdirectxinfo.cpp

"$(INTDIR)\mxdirectxinfo.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\mxdirectx\legodxinfo.cpp

"$(INTDIR)\legodxinfo.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\CONFIG\config.cpp

"$(INTDIR)\config.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\CONFIG\ConfigCommandLineInfo.cpp

"$(INTDIR)\ConfigCommandLineInfo.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\CONFIG\MainDlg.cpp

"$(INTDIR)\MainDlg.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\CONFIG\detectdx5.cpp

"$(INTDIR)\detectdx5.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\CONFIG\StdAfx.cpp

"$(INTDIR)\StdAfx.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\CONFIG\res\config.rc

!IF  "$(CFG)" == "CONFIG - Win32 Release"


"$(INTDIR)\config.res" : $(SOURCE) "$(INTDIR)"
   $(RSC) /l 0x409 /fo"$(INTDIR)/config.res" /i "CONFIG\res" /d "NDEBUG" /d "_AFXDLL" $(SOURCE)


!ELSEIF  "$(CFG)" == "CONFIG - Win32 Debug"


"$(INTDIR)\config.res" : $(SOURCE) "$(INTDIR)"
   $(RSC) /l 0x409 /fo"$(INTDIR)/config.res" /i "CONFIG\res" /d "_DEBUG" /d "_AFXDLL" $(SOURCE)


!ENDIF 

# End Source File
# End Target
################################################################################
# Begin Target

# Name "LEGO1 - Win32 Release"
# Name "LEGO1 - Win32 Debug"

!IF  "$(CFG)" == "LEGO1 - Win32 Release"

!ELSEIF  "$(CFG)" == "LEGO1 - Win32 Debug"

!ENDIF 

################################################################################
# Begin Source File

SOURCE=.\LEGO1\res\lego1.rc

!IF  "$(CFG)" == "LEGO1 - Win32 Release"


"$(INTDIR)\lego1.res" : $(SOURCE) "$(INTDIR)"
   $(RSC) /l 0x409 /fo"$(INTDIR)/lego1.res" /i "LEGO1\res" /d "NDEBUG" $(SOURCE)


!ELSEIF  "$(CFG)" == "LEGO1 - Win32 Debug"


"$(INTDIR)\lego1.res" : $(SOURCE) "$(INTDIR)"
   $(RSC) /l 0x409 /fo"$(INTDIR)/lego1.res" /i "LEGO1\res" /d "_DEBUG" $(SOURCE)


!ENDIF 

# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\worlds\score.cpp

"$(INTDIR)\score.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\actors\helicopter.cpp

"$(INTDIR)\helicopter.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\worlds\gasstation.cpp

"$(INTDIR)\gasstation.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\audio\legocachsound.cpp

"$(INTDIR)\legocachsound.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\common\legoobjectfactory.cpp

"$(INTDIR)\legoobjectfactory.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\actors\skateboard.cpp

"$(INTDIR)\skateboard.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\entity\legoentity.cpp

"$(INTDIR)\legoentity.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\audio\lego3dsound.cpp

"$(INTDIR)\lego3dsound.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\entity\legocameracontroller.cpp

"$(INTDIR)\legocameracontroller.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\race\legoracers.cpp

"$(INTDIR)\legoracers.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\race\legoraceactor.cpp

"$(INTDIR)\legoraceactor.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\common\legostate.cpp

"$(INTDIR)\legostate.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\actors\buildings.cpp

"$(INTDIR)\buildings.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\common\misc.cpp

"$(INTDIR)\misc.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\race\legorace.cpp

"$(INTDIR)\legorace.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\actors\pizzeria.cpp

"$(INTDIR)\pizzeria.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\worlds\elevatorbottom.cpp

"$(INTDIR)\elevatorbottom.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\audio\legoloadcachesoundpresenter.cpp

"$(INTDIR)\legoloadcachesoundpresenter.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\actors\act2actor.cpp

"$(INTDIR)\act2actor.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\actors\islepathactor.cpp

"$(INTDIR)\islepathactor.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\paths\legopathstruct.cpp

"$(INTDIR)\legopathstruct.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\paths\legoanimactor.cpp

"$(INTDIR)\legoanimactor.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\entity\legoworld.cpp

"$(INTDIR)\legoworld.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\build\legocarbuild.cpp

"$(INTDIR)\legocarbuild.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\common\legoplantmanager.cpp

"$(INTDIR)\legoplantmanager.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\actors\bumpbouy.cpp

"$(INTDIR)\bumpbouy.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\modeldb\modeldb.cpp

"$(INTDIR)\modeldb.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\actors\racecar.cpp

"$(INTDIR)\racecar.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\control\legocontrolmanager.cpp

"$(INTDIR)\legocontrolmanager.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\audio\legosoundmanager.cpp

"$(INTDIR)\legosoundmanager.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\paths\legoextraactor.cpp

"$(INTDIR)\legoextraactor.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\actors\isleactor.cpp

"$(INTDIR)\isleactor.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\actors\radio.cpp

"$(INTDIR)\radio.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\entity\legoactor.cpp

"$(INTDIR)\legoactor.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\paths\legopathactor.cpp

"$(INTDIR)\legopathactor.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\common\legobuildingmanager.cpp

"$(INTDIR)\legobuildingmanager.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\worlds\isle.cpp

"$(INTDIR)\isle.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\actors\motorcycle.cpp

"$(INTDIR)\motorcycle.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\actors\ambulance.cpp

"$(INTDIR)\ambulance.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\worlds\infocenterdoor.cpp

"$(INTDIR)\infocenterdoor.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\common\legovariables.cpp

"$(INTDIR)\legovariables.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\actors\pizza.cpp

"$(INTDIR)\pizza.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\common\legogamestate.cpp

"$(INTDIR)\legogamestate.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\audio\legocachesoundmanager.cpp

"$(INTDIR)\legocachesoundmanager.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\common\legoutils.cpp

"$(INTDIR)\legoutils.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\actors\act3actors.cpp

"$(INTDIR)\act3actors.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\control\legometerpresenter.cpp

"$(INTDIR)\legometerpresenter.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\common\legoactioncontrolpresenter.cpp

"$(INTDIR)\legoactioncontrolpresenter.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\common\mxcontrolpresenter.cpp

"$(INTDIR)\mxcontrolpresenter.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\paths\legopathpresenter.cpp

"$(INTDIR)\legopathpresenter.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\common\legophoneme.cpp

"$(INTDIR)\legophoneme.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\paths\legopathcontroller.cpp

"$(INTDIR)\legopathcontroller.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\audio\lego3dwavepresenter.cpp

"$(INTDIR)\lego3dwavepresenter.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\common\legoanimmmpresenter.cpp

"$(INTDIR)\legoanimmmpresenter.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\common\mxtransitionmanager.cpp

"$(INTDIR)\mxtransitionmanager.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\actors\towtrack.cpp

"$(INTDIR)\towtrack.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\entity\act2policestation.cpp

"$(INTDIR)\act2policestation.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\video\legophonemepresenter.cpp

"$(INTDIR)\legophonemepresenter.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\video\legotexturepresenter.cpp

"$(INTDIR)\legotexturepresenter.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\worlds\legoact2.cpp

"$(INTDIR)\legoact2.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\main\scripts.cpp

"$(INTDIR)\scripts.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\entity\legoentitypresenter.cpp

"$(INTDIR)\legoentitypresenter.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\actors\act3ammo.cpp

"$(INTDIR)\act3ammo.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\entity\legonavcontroller.cpp

"$(INTDIR)\legonavcontroller.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\paths\legopathboundary.cpp

"$(INTDIR)\legopathboundary.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\main\legomain.cpp

"$(INTDIR)\legomain.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\input\legoinputmanager.cpp

"$(INTDIR)\legoinputmanager.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\race\legoracemap.cpp

"$(INTDIR)\legoracemap.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\worlds\jukebox.cpp

"$(INTDIR)\jukebox.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\video\legoflctexturepresenter.cpp

"$(INTDIR)\legoflctexturepresenter.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\worlds\police.cpp

"$(INTDIR)\police.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\common\legoanimationmanager.cpp

"$(INTDIR)\legoanimationmanager.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\entity\legopovcontroller.cpp

"$(INTDIR)\legopovcontroller.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\common\legotesttimer.cpp

"$(INTDIR)\legotesttimer.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\common\legotextureinfo.cpp

"$(INTDIR)\legotextureinfo.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\actors\doors.cpp

"$(INTDIR)\doors.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\entity\legoworldpresenter.cpp

"$(INTDIR)\legoworldpresenter.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\actors\dunebuggy.cpp

"$(INTDIR)\dunebuggy.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\video\legoanimpresenter.cpp

"$(INTDIR)\legoanimpresenter.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\worlds\infocenter.cpp

"$(INTDIR)\infocenter.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\race\raceskel.cpp

"$(INTDIR)\raceskel.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\worlds\act3.cpp

"$(INTDIR)\act3.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\common\mxcompositemediapresenter.cpp

"$(INTDIR)\mxcompositemediapresenter.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\worlds\hospital.cpp

"$(INTDIR)\hospital.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\actors\bike.cpp

"$(INTDIR)\bike.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\entity\legoactorpresenter.cpp

"$(INTDIR)\legoactorpresenter.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\worlds\registrationbook.cpp

"$(INTDIR)\registrationbook.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\build\legocarbuildpresenter.cpp

"$(INTDIR)\legocarbuildpresenter.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\video\legopalettepresenter.cpp

"$(INTDIR)\legopalettepresenter.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\entity\act2brick.cpp

"$(INTDIR)\act2brick.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\video\legovideomanager.cpp

"$(INTDIR)\legovideomanager.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\video\legopartpresenter.cpp

"$(INTDIR)\legopartpresenter.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\actors\jetski.cpp

"$(INTDIR)\jetski.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\audio\mxbackgroundaudiomanager.cpp

"$(INTDIR)\mxbackgroundaudiomanager.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\video\legomodelpresenter.cpp

"$(INTDIR)\legomodelpresenter.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\race\legoracespecial.cpp

"$(INTDIR)\legoracespecial.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\worlds\historybook.cpp

"$(INTDIR)\historybook.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\common\legocharactermanager.cpp

"$(INTDIR)\legocharactermanager.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\legoomni\src\actors\jukeboxentity.cpp

"$(INTDIR)\jukeboxentity.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\LegoOmni.def

!IF  "$(CFG)" == "LEGO1 - Win32 Release"

!ELSEIF  "$(CFG)" == "LEGO1 - Win32 Debug"

!ENDIF 

# End Source File
################################################################################
# Begin Project Dependency

# Project_Dep_Name "misc"

!IF  "$(CFG)" == "LEGO1 - Win32 Release"

"misc - Win32 Release" : 
   $(MAKE) /$(MAKEFLAGS) /F ".\isle.mak" CFG="misc - Win32 Release" 

!ELSEIF  "$(CFG)" == "LEGO1 - Win32 Debug"

"misc - Win32 Debug" : 
   $(MAKE) /$(MAKEFLAGS) /F ".\isle.mak" CFG="misc - Win32 Debug" 

!ENDIF 

# End Project Dependency
################################################################################
# Begin Project Dependency

# Project_Dep_Name "geom"

!IF  "$(CFG)" == "LEGO1 - Win32 Release"

"geom - Win32 Release" : 
   $(MAKE) /$(MAKEFLAGS) /F ".\isle.mak" CFG="geom - Win32 Release" 

!ELSEIF  "$(CFG)" == "LEGO1 - Win32 Debug"

"geom - Win32 Debug" : 
   $(MAKE) /$(MAKEFLAGS) /F ".\isle.mak" CFG="geom - Win32 Debug" 

!ENDIF 

# End Project Dependency
################################################################################
# Begin Project Dependency

# Project_Dep_Name "mxdirectx"

!IF  "$(CFG)" == "LEGO1 - Win32 Release"

"mxdirectx - Win32 Release" : 
   $(MAKE) /$(MAKEFLAGS) /F ".\isle.mak" CFG="mxdirectx - Win32 Release" 

!ELSEIF  "$(CFG)" == "LEGO1 - Win32 Debug"

"mxdirectx - Win32 Debug" : 
   $(MAKE) /$(MAKEFLAGS) /F ".\isle.mak" CFG="mxdirectx - Win32 Debug" 

!ENDIF 

# End Project Dependency
################################################################################
# Begin Project Dependency

# Project_Dep_Name "anim"

!IF  "$(CFG)" == "LEGO1 - Win32 Release"

"anim - Win32 Release" : 
   $(MAKE) /$(MAKEFLAGS) /F ".\isle.mak" CFG="anim - Win32 Release" 

!ELSEIF  "$(CFG)" == "LEGO1 - Win32 Debug"

"anim - Win32 Debug" : 
   $(MAKE) /$(MAKEFLAGS) /F ".\isle.mak" CFG="anim - Win32 Debug" 

!ENDIF 

# End Project Dependency
################################################################################
# Begin Project Dependency

# Project_Dep_Name "shape"

!IF  "$(CFG)" == "LEGO1 - Win32 Release"

"shape - Win32 Release" : 
   $(MAKE) /$(MAKEFLAGS) /F ".\isle.mak" CFG="shape - Win32 Release" 

!ELSEIF  "$(CFG)" == "LEGO1 - Win32 Debug"

"shape - Win32 Debug" : 
   $(MAKE) /$(MAKEFLAGS) /F ".\isle.mak" CFG="shape - Win32 Debug" 

!ENDIF 

# End Project Dependency
################################################################################
# Begin Project Dependency

# Project_Dep_Name "tglrl"

!IF  "$(CFG)" == "LEGO1 - Win32 Release"

"tglrl - Win32 Release" : 
   $(MAKE) /$(MAKEFLAGS) /F ".\isle.mak" CFG="tglrl - Win32 Release" 

!ELSEIF  "$(CFG)" == "LEGO1 - Win32 Debug"

"tglrl - Win32 Debug" : 
   $(MAKE) /$(MAKEFLAGS) /F ".\isle.mak" CFG="tglrl - Win32 Debug" 

!ENDIF 

# End Project Dependency
################################################################################
# Begin Project Dependency

# Project_Dep_Name "realtime"

!IF  "$(CFG)" == "LEGO1 - Win32 Release"

"realtime - Win32 Release" : 
   $(MAKE) /$(MAKEFLAGS) /F ".\isle.mak" CFG="realtime - Win32 Release" 

!ELSEIF  "$(CFG)" == "LEGO1 - Win32 Debug"

"realtime - Win32 Debug" : 
   $(MAKE) /$(MAKEFLAGS) /F ".\isle.mak" CFG="realtime - Win32 Debug" 

!ENDIF 

# End Project Dependency
################################################################################
# Begin Project Dependency

# Project_Dep_Name "viewmanager"

!IF  "$(CFG)" == "LEGO1 - Win32 Release"

"viewmanager - Win32 Release" : 
   $(MAKE) /$(MAKEFLAGS) /F ".\isle.mak" CFG="viewmanager - Win32 Release" 

!ELSEIF  "$(CFG)" == "LEGO1 - Win32 Debug"

"viewmanager - Win32 Debug" : 
   $(MAKE) /$(MAKEFLAGS) /F ".\isle.mak" CFG="viewmanager - Win32 Debug" 

!ENDIF 

# End Project Dependency
################################################################################
# Begin Project Dependency

# Project_Dep_Name "roi"

!IF  "$(CFG)" == "LEGO1 - Win32 Release"

"roi - Win32 Release" : 
   $(MAKE) /$(MAKEFLAGS) /F ".\isle.mak" CFG="roi - Win32 Release" 

!ELSEIF  "$(CFG)" == "LEGO1 - Win32 Debug"

"roi - Win32 Debug" : 
   $(MAKE) /$(MAKEFLAGS) /F ".\isle.mak" CFG="roi - Win32 Debug" 

!ENDIF 

# End Project Dependency
################################################################################
# Begin Project Dependency

# Project_Dep_Name "3dmanager"

!IF  "$(CFG)" == "LEGO1 - Win32 Release"

"3dmanager - Win32 Release" : 
   $(MAKE) /$(MAKEFLAGS) /F ".\isle.mak" CFG="3dmanager - Win32 Release" 

!ELSEIF  "$(CFG)" == "LEGO1 - Win32 Debug"

"3dmanager - Win32 Debug" : 
   $(MAKE) /$(MAKEFLAGS) /F ".\isle.mak" CFG="3dmanager - Win32 Debug" 

!ENDIF 

# End Project Dependency
################################################################################
# Begin Project Dependency

# Project_Dep_Name "omni"

!IF  "$(CFG)" == "LEGO1 - Win32 Release"

"omni - Win32 Release" : 
   $(MAKE) /$(MAKEFLAGS) /F ".\isle.mak" CFG="omni - Win32 Release" 

!ELSEIF  "$(CFG)" == "LEGO1 - Win32 Debug"

"omni - Win32 Debug" : 
   $(MAKE) /$(MAKEFLAGS) /F ".\isle.mak" CFG="omni - Win32 Debug" 

!ENDIF 

# End Project Dependency
################################################################################
# Begin Project Dependency

# Project_Dep_Name "streamprovider"

!IF  "$(CFG)" == "LEGO1 - Win32 Release"

"streamprovider - Win32 Release" : 
   $(MAKE) /$(MAKEFLAGS) /F ".\isle.mak" CFG="streamprovider - Win32 Release" 

!ELSEIF  "$(CFG)" == "LEGO1 - Win32 Debug"

"streamprovider - Win32 Debug" : 
   $(MAKE) /$(MAKEFLAGS) /F ".\isle.mak" CFG="streamprovider - Win32 Debug" 

!ENDIF 

# End Project Dependency
# End Target
################################################################################
# Begin Target

# Name "misc - Win32 Release"
# Name "misc - Win32 Debug"

!IF  "$(CFG)" == "misc - Win32 Release"

!ELSEIF  "$(CFG)" == "misc - Win32 Debug"

!ENDIF 

################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\sources\misc\legotexture.cpp

"$(INTDIR)\legotexture.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\sources\misc\legostorage.cpp

"$(INTDIR)\legostorage.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\sources\misc\legoimage.cpp

"$(INTDIR)\legoimage.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\sources\misc\legocontainer.cpp

"$(INTDIR)\legocontainer.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\sources\misc\legotree.cpp

"$(INTDIR)\legotree.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
# End Target
################################################################################
# Begin Target

# Name "geom - Win32 Release"
# Name "geom - Win32 Debug"

!IF  "$(CFG)" == "geom - Win32 Release"

!ELSEIF  "$(CFG)" == "geom - Win32 Debug"

!ENDIF 

################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\sources\geom\legoweedge.cpp

"$(INTDIR)\legoweedge.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\sources\geom\legowegedge.cpp

"$(INTDIR)\legowegedge.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\sources\misc\legospline.cpp

"$(INTDIR)\legospline.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
# End Target
################################################################################
# Begin Target

# Name "mxdirectx - Win32 Release"
# Name "mxdirectx - Win32 Debug"

!IF  "$(CFG)" == "mxdirectx - Win32 Release"

!ELSEIF  "$(CFG)" == "mxdirectx - Win32 Debug"

!ENDIF 

################################################################################
# Begin Source File

SOURCE=.\LEGO1\mxdirectx\mxdirect3d.cpp

"$(INTDIR)\mxdirect3d.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\mxdirectx\mxdirectxinfo.cpp

"$(INTDIR)\mxdirectxinfo.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\mxdirectx\legodxinfo.cpp

"$(INTDIR)\legodxinfo.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\mxdirectx\mxdirectdraw.cpp

"$(INTDIR)\mxdirectdraw.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
# End Target
################################################################################
# Begin Target

# Name "anim - Win32 Release"
# Name "anim - Win32 Debug"

!IF  "$(CFG)" == "anim - Win32 Release"

!ELSEIF  "$(CFG)" == "anim - Win32 Debug"

!ENDIF 

################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\sources\anim\legoanimscene.cpp

"$(INTDIR)\legoanimscene.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\sources\anim\legoanim.cpp

"$(INTDIR)\legoanim.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
# End Target
################################################################################
# Begin Target

# Name "shape - Win32 Release"
# Name "shape - Win32 Debug"

!IF  "$(CFG)" == "shape - Win32 Release"

!ELSEIF  "$(CFG)" == "shape - Win32 Debug"

!ENDIF 

################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\sources\shape\legobox.cpp

"$(INTDIR)\legobox.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\sources\shape\legosphere.cpp

"$(INTDIR)\legosphere.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\sources\shape\legovertex.cpp

"$(INTDIR)\legovertex.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\sources\shape\legomesh.cpp

"$(INTDIR)\legomesh.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\sources\shape\legocolor.cpp

"$(INTDIR)\legocolor.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
# End Target
################################################################################
# Begin Target

# Name "tglrl - Win32 Release"
# Name "tglrl - Win32 Debug"

!IF  "$(CFG)" == "tglrl - Win32 Release"

!ELSEIF  "$(CFG)" == "tglrl - Win32 Debug"

!ENDIF 

################################################################################
# Begin Source File

SOURCE=.\LEGO1\tgl\d3drm\tglrl40.cpp

"$(INTDIR)\tglrl40.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
# End Target
################################################################################
# Begin Target

# Name "realtime - Win32 Release"
# Name "realtime - Win32 Debug"

!IF  "$(CFG)" == "realtime - Win32 Release"

!ELSEIF  "$(CFG)" == "realtime - Win32 Debug"

!ENDIF 

################################################################################
# Begin Source File

SOURCE=.\LEGO1\realtime\orientableroi.cpp

"$(INTDIR)\orientableroi.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\realtime\realtimeview.cpp

"$(INTDIR)\realtimeview.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
# End Target
################################################################################
# Begin Target

# Name "viewmanager - Win32 Release"
# Name "viewmanager - Win32 Debug"

!IF  "$(CFG)" == "viewmanager - Win32 Release"

!ELSEIF  "$(CFG)" == "viewmanager - Win32 Debug"

!ENDIF 

################################################################################
# Begin Source File

SOURCE=.\LEGO1\viewmanager\viewmanager.cpp

"$(INTDIR)\viewmanager.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\viewmanager\viewlodlist.cpp

"$(INTDIR)\viewlodlist.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
# End Target
################################################################################
# Begin Target

# Name "roi - Win32 Release"
# Name "roi - Win32 Debug"

!IF  "$(CFG)" == "roi - Win32 Release"

!ELSEIF  "$(CFG)" == "roi - Win32 Debug"

!ENDIF 

################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\sources\roi\legoroi.cpp

"$(INTDIR)\legoroi.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\sources\roi\legolod.cpp

"$(INTDIR)\legolod.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
# End Target
################################################################################
# Begin Target

# Name "3dmanager - Win32 Release"
# Name "3dmanager - Win32 Debug"

!IF  "$(CFG)" == "3dmanager - Win32 Release"

!ELSEIF  "$(CFG)" == "3dmanager - Win32 Debug"

!ENDIF 

################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\sources\3dmanager\lego3dview.cpp

"$(INTDIR)\lego3dview.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\sources\3dmanager\lego3dmanager.cpp

"$(INTDIR)\lego3dmanager.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\sources\3dmanager\legoview1.cpp

"$(INTDIR)\legoview1.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\lego\sources\3dmanager\tglsurface.cpp

"$(INTDIR)\tglsurface.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
# End Target
################################################################################
# Begin Target

# Name "omni - Win32 Release"
# Name "omni - Win32 Debug"

!IF  "$(CFG)" == "omni - Win32 Release"

!ELSEIF  "$(CFG)" == "omni - Win32 Debug"

!ENDIF 

################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\notify\mxnotificationmanager.cpp

"$(INTDIR)\mxnotificationmanager.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\common\mxdebug.cpp

"$(INTDIR)\mxdebug.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\common\mxmisc.cpp

"$(INTDIR)\mxmisc.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\common\mxatom.cpp

"$(INTDIR)\mxatom.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\action\mxdsaction.cpp

"$(INTDIR)\mxdsaction.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\common\mxtimer.cpp

"$(INTDIR)\mxtimer.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\common\mxcore.cpp

"$(INTDIR)\mxcore.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\common\mxstring.cpp

"$(INTDIR)\mxstring.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\audio\mxsoundmanager.cpp

"$(INTDIR)\mxsoundmanager.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\main\mxmain.cpp

"$(INTDIR)\mxmain.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\notify\mxactionnotificationparam.cpp

"$(INTDIR)\mxactionnotificationparam.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\common\mxobjectfactory.cpp

"$(INTDIR)\mxobjectfactory.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\audio\mxsoundpresenter.cpp

"$(INTDIR)\mxsoundpresenter.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\audio\mxwavepresenter.cpp

"$(INTDIR)\mxwavepresenter.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\video\mxvideopresenter.cpp

"$(INTDIR)\mxvideopresenter.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\video\mxflcpresenter.cpp

"$(INTDIR)\mxflcpresenter.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\video\mxsmkpresenter.cpp

"$(INTDIR)\mxsmkpresenter.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\video\mxloopingflcpresenter.cpp

"$(INTDIR)\mxloopingflcpresenter.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\video\mxloopingsmkpresenter.cpp

"$(INTDIR)\mxloopingsmkpresenter.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\common\mxpresenter.cpp

"$(INTDIR)\mxpresenter.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\common\mxmediapresenter.cpp

"$(INTDIR)\mxmediapresenter.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\common\mxcompositepresenter.cpp

"$(INTDIR)\mxcompositepresenter.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\system\mxcriticalsection.cpp

"$(INTDIR)\mxcriticalsection.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\define.cpp

"$(INTDIR)\define.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\common\mxutilities.cpp

"$(INTDIR)\mxutilities.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\common\mxvariabletable.cpp

"$(INTDIR)\mxvariabletable.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\stream\mxdssubscriber.cpp

"$(INTDIR)\mxdssubscriber.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\common\mxpresentationmanager.cpp

"$(INTDIR)\mxpresentationmanager.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\system\mxticklethread.cpp

"$(INTDIR)\mxticklethread.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\audio\mxaudiomanager.cpp

"$(INTDIR)\mxaudiomanager.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\system\mxautolock.cpp

"$(INTDIR)\mxautolock.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\stream\mxstreamer.cpp

"$(INTDIR)\mxstreamer.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\video\mxstillpresenter.cpp

"$(INTDIR)\mxstillpresenter.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\video\mxdisplaysurface.cpp

"$(INTDIR)\mxdisplaysurface.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\video\mxbitmap.cpp

"$(INTDIR)\mxbitmap.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\video\flic.cpp

"$(INTDIR)\flic.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\common\mxticklemanager.cpp

"$(INTDIR)\mxticklemanager.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\stream\mxdschunk.cpp

"$(INTDIR)\mxdschunk.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\video\mxvideomanager.cpp

"$(INTDIR)\mxvideomanager.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\video\mxvideoparamflags.cpp

"$(INTDIR)\mxvideoparamflags.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\video\mxvideoparam.cpp

"$(INTDIR)\mxvideoparam.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\video\mxpalette.cpp

"$(INTDIR)\mxpalette.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\system\mxthread.cpp

"$(INTDIR)\mxthread.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\action\mxdsobject.cpp

"$(INTDIR)\mxdsobject.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\event\mxeventmanager.cpp

"$(INTDIR)\mxeventmanager.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\audio\mxmusicmanager.cpp

"$(INTDIR)\mxmusicmanager.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\stream\mxstreamcontroller.cpp

"$(INTDIR)\mxstreamcontroller.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\audio\mxmusicpresenter.cpp

"$(INTDIR)\mxmusicpresenter.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\audio\mxmidipresenter.cpp

"$(INTDIR)\mxmidipresenter.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\audio\mxloopingmidipresenter.cpp

"$(INTDIR)\mxloopingmidipresenter.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\event\mxeventpresenter.cpp

"$(INTDIR)\mxeventpresenter.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\stream\mxstreamchunk.cpp

"$(INTDIR)\mxstreamchunk.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\video\mxregion.cpp

"$(INTDIR)\mxregion.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\video\mxsmk.cpp

"$(INTDIR)\mxsmk.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\stream\mxramstreamcontroller.cpp

"$(INTDIR)\mxramstreamcontroller.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\stream\mxdsbuffer.cpp

"$(INTDIR)\mxdsbuffer.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\stream\mxdiskstreamcontroller.cpp

"$(INTDIR)\mxdiskstreamcontroller.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\system\mxsemaphore.cpp

"$(INTDIR)\mxsemaphore.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\action\mxdsobjectaction.cpp

"$(INTDIR)\mxdsobjectaction.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\action\mxdsmediaaction.cpp

"$(INTDIR)\mxdsmediaaction.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\action\mxdsanim.cpp

"$(INTDIR)\mxdsanim.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\action\mxdssound.cpp

"$(INTDIR)\mxdssound.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\action\mxdsevent.cpp

"$(INTDIR)\mxdsevent.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\action\mxdsstill.cpp

"$(INTDIR)\mxdsstill.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\action\mxdsmultiaction.cpp

"$(INTDIR)\mxdsmultiaction.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\action\mxdsserialaction.cpp

"$(INTDIR)\mxdsserialaction.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\action\mxdsparallelaction.cpp

"$(INTDIR)\mxdsparallelaction.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\action\mxdsselectaction.cpp

"$(INTDIR)\mxdsselectaction.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\stream\mxdsfile.cpp

"$(INTDIR)\mxdsfile.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\stream\mxio.cpp

"$(INTDIR)\mxio.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\action\mxdsstreamingaction.cpp

"$(INTDIR)\mxdsstreamingaction.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
# End Target
################################################################################
# Begin Target

# Name "streamprovider - Win32 Release"
# Name "streamprovider - Win32 Debug"

!IF  "$(CFG)" == "streamprovider - Win32 Release"

!ELSEIF  "$(CFG)" == "streamprovider - Win32 Debug"

!ENDIF 

################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\stream\mxramstreamprovider.cpp

"$(INTDIR)\mxramstreamprovider.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
################################################################################
# Begin Source File

SOURCE=.\LEGO1\omni\src\stream\mxdiskstreamprovider.cpp

"$(INTDIR)\mxdiskstreamprovider.obj" : $(SOURCE) "$(INTDIR)"
   $(CPP) $(CPP_PROJ) $(SOURCE)


# End Source File
# End Target
# End Project
################################################################################
