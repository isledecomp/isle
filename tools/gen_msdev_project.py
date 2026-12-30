#!/usr/bin/env python3
"""Generate isle.mak, the project for Microsoft Developer Studio 4.2.

Usage:  python3 tools/gen_msdev_project.py [--check]

CMake doesn't run on Windows 9x or NT 4, so the repository carries a project
that Developer Studio opens directly. The lists of source files come from
CMakeLists.txt. Run this script after a change to them; --check only reports
whether isle.mak is up to date.
"""

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MAKEFILE = ROOT / "isle.mak"
RULE = "#" * 80

APPLICATION = ('"Win32 (x86) Application"', "0x0101")
DYNAMIC_LIBRARY = ('"Win32 (x86) Dynamic-Link Library"', "0x0102")
STATIC_LIBRARY = ('"Win32 (x86) Static Library"', "0x0104")

INCLUDES = [
    "util",
    "LEGO1",
    r"LEGO1\omni\include",
    r"LEGO1\lego\sources",
    r"LEGO1\lego\legoomni\include",
    r"LEGO1\lego\legoomni\include\actions",
    r"3rdparty\smartheap",
    r"3rdparty\smacker",
    r"3rdparty\vec",
    r"3rdparty\dx5\inc",
]
SMARTHEAP = r"3rdparty\smartheap\SHLW32MT.LIB"
SMARTHEAP_INCLUDE = '/FI"SMRTHEAP.HPP"'
# CMakeLists.txt leaves out kernel32.lib: its place decides the order of the imports
DEFAULT_LIBRARIES = (
    "user32.lib gdi32.lib winspool.lib comdlg32.lib advapi32.lib shell32.lib"
    " ole32.lib oleaut32.lib uuid.lib odbc32.lib odbccp32.lib"
)
# The order of the static libraries on the linker's command line in CMakeLists.txt
LEGO1_LIBRARIES = [
    "misc",
    "geom",
    "mxdirectx",
    "anim",
    "shape",
    "tglrl",
    "realtime",
    "viewmanager",
    "roi",
    "3dmanager",
    "omni",
    "streamprovider",
]


class Project:
    def __init__(self, name, kind, sources, defines, libraries="", depends=(), includes=None, mfc=False):
        self.name = name
        self.kind = kind
        self.sources = [source.replace("/", "\\") for source in sources]
        self.defines = defines
        self.libraries = libraries
        self.depends = depends
        self.includes = INCLUDES if includes is None else includes
        self.mfc = mfc

    def smartheap(self, config):
        """The debug C runtime has its own heap, which doesn't link together with SmartHeap."""
        return not self.mfc and config == "Release"

    @property
    def output(self):
        return self.name + {APPLICATION: ".EXE", DYNAMIC_LIBRARY: ".DLL", STATIC_LIBRARY: ".lib"}[self.kind]

    def configuration(self, config):
        return f"{self.name} - Win32 {config}"


def read_sources():
    """The source files of every target in CMakeLists.txt."""
    text = (ROOT / "CMakeLists.txt").read_text()
    pattern = r"add_(?:library|executable)\((\S+) (?:STATIC|SHARED|WIN32)\n(.*?)\n\s*\)"
    result = {}
    for name, sources in re.findall(pattern, text, re.S):
        result[name.replace("${ARG_SUFFIX}", "").replace("${NAME}", "lego1")] = sources.split()
    return result


def projects():
    sources = read_sources()
    libraries = [name for name in sources if name not in ("lego1", "isle", "config")]
    if sorted(libraries) != sorted(LEGO1_LIBRARIES):
        raise SystemExit("The static libraries in CMakeLists.txt changed: update LEGO1_LIBRARIES")

    lego1_defines = ["DIRECTX5_SDK", "ENABLE_DECOMP_ASSERTS"]
    result = [
        Project(
            "ISLE",
            APPLICATION,
            sources["isle"],
            ["ENABLE_DECOMP_ASSERTS", "ISLE_APP"],
            "winmm.lib advapi32.lib gdi32.lib user32.lib dsound.lib {out}/LEGO1.lib",
            ["LEGO1"],
        ),
        Project(
            "CONFIG",
            APPLICATION,
            sources["config"],
            ["DIRECT3D_VERSION=0x500", "ENABLE_DECOMP_ASSERTS", "MXDIRECTX_FOR_CONFIG"],
            "ddraw.lib dsound.lib dxguid.lib {mfc} kernel32.lib",
            includes=["util", "LEGO1", r"3rdparty\dx5\inc"],
            mfc=True,
        ),
        Project(
            "LEGO1",
            DYNAMIC_LIBRARY,
            sources["lego1"] + ["LEGO1/LegoOmni.def"],
            lego1_defines,
            "{crt} oldnames.lib winmm.lib dinput.lib dsound.lib ddraw.lib kernel32.lib user32.lib"
            " gdi32.lib d3drm.lib dxguid.lib"
            + "".join(f" {{out}}/{name}.lib" for name in LEGO1_LIBRARIES[:-1])
            + r" 3rdparty\smacker\smackw32.lib {out}/streamprovider.lib",
            LEGO1_LIBRARIES,
        ),
    ]
    result += [Project(name, STATIC_LIBRARY, sources[name], lego1_defines) for name in LEGO1_LIBRARIES]
    return result


def wrap(text, width=79):
    """Break a long macro the way Developer Studio does: a backslash, then a space."""
    lines = [""]
    for word in re.findall(r'(?:"[^"]*"|\S)+', text):
        if lines[-1] and len(lines[-1]) + 1 + len(word) > width:
            lines[-1] += "\\"
            lines.append("")
        lines[-1] += (" " if lines[-1] or len(lines) > 1 else "") + word
    return lines


def condition(project, keyword, config):
    return f'!{keyword}  "$(CFG)" == "{project.configuration(config)}"'


def compiler_options(project, config):
    debug = config == "Debug"
    runtime = ("/MD" if project.mfc else "/MT") + ("d" if debug else "")
    options = ["/nologo", runtime, "/W3"]
    options += ["/Gm", "/GX", "/Zi", "/Od"] if debug else ["/GX", "/Zi", "/O2"]
    options += [f'/I "{path}"' for path in project.includes]
    defines = ["WIN32", "_DEBUG" if debug else "NDEBUG", "_WINDOWS"] + project.defines
    defines += ["_AFXDLL"] if project.mfc else []
    options += [SMARTHEAP_INCLUDE] if project.smartheap(config) else []
    options += [f"/D {define}" if "=" in define else f'/D "{define}"' for define in defines]
    return " ".join(options)


def linker_libraries(project, config):
    debug = config == "Debug"
    mfc = "mfc42d.lib mfcs42d.lib msvcrtd.lib" if debug else "mfc42.lib mfcs42.lib msvcrt.lib"
    crt = "libcmtd.lib" if debug else "libcmt.lib"
    libraries = project.libraries.format(out=config, mfc=mfc, crt=crt).split()
    if project.smartheap(config):
        libraries.insert(0, SMARTHEAP)
    return " ".join(libraries + [name for name in DEFAULT_LIBRARIES.split() if name not in libraries])


def linker_options(project, config):
    options = ["/subsystem:windows"] + (["/dll"] if project.kind == DYNAMIC_LIBRARY else [])
    end = ["/debug"] if config == "Debug" else []
    end += ["/machine:I386"]
    return options, end


def configuration_section(project, config, first):
    debug = config == "Debug"
    define = "_DEBUG" if debug else "NDEBUG"
    out, intermediate = config, f"{config}\\{project.name}"
    mfc = 2 if project.mfc else 0
    static = project.kind == STATIC_LIBRARY
    target = f'"$(OUTDIR)\\{project.output}"'
    objects = [Path(source.replace("\\", "/")).stem for source in project.sources if source.endswith(".cpp")]
    resources = [Path(source.replace("\\", "/")).stem for source in project.sources if source.endswith(".rc")]
    built = [f"{name}.obj" for name in objects] + [f"{name}.res" for name in resources]
    definition = [source for source in project.sources if source.endswith(".def")]

    lines = [condition(project, "IF" if first else "ELSEIF", config), ""]
    for base in ("BASE ", ""):
        lines += [
            f"# PROP {base}Use_MFC {mfc}",
            f"# PROP {base}Use_Debug_Libraries {int(debug)}",
            f'# PROP {base}Output_Dir "{out}"',
            f'# PROP {base}Intermediate_Dir "{intermediate}"',
            f'# PROP {base}Target_Dir ""',
        ]
    lines += [f"OUTDIR=.\\{out}", f"INTDIR=.\\{intermediate}", ""]
    depends = "".join(f'"{name} - Win32 {config}" ' for name in project.depends)
    lines += wrap(f"ALL : {depends}{target}") + ["", "CLEAN : "]
    lines += [f'\t-@erase "$(INTDIR)\\{name}"' for name in built]
    lines += [f'\t-@erase "$(OUTDIR)\\{project.output}"', ""]
    for macro in ("OUTDIR", "INTDIR"):
        lines += [f'"$({macro})" :', f'    if not exist "$({macro})/$(NULL)" mkdir "$({macro})"', ""]

    options = compiler_options(project, config)
    lines += ["CPP=cl.exe"]
    lines += [f"# ADD BASE CPP {options} /c", f"# ADD CPP {options} /c"]
    lines += wrap(f'CPP_PROJ={options} /Fo"$(INTDIR)/" /Fd"$(INTDIR)/" /c ')
    lines += [f"CPP_OBJS=.\\{intermediate}/", "CPP_SBRS=.\\.", ""]
    for destination, extension in (("OBJS", "obj"), ("SBRS", "sbr")):
        for source in ("c", "cpp", "cxx"):
            lines += [f".{source}{{$(CPP_{destination})}}.{extension}:", "   $(CPP) $(CPP_PROJ) $<  ", ""]

    if not static:
        lines += ["MTL=mktyplib.exe"]
        lines += [f'# ADD {base}MTL /nologo /D "{define}" /win32' for base in ("BASE ", "")]
        lines += [f'MTL_PROJ=/nologo /D "{define}" /win32 ']
    lines += ["RSC=rc.exe"]
    resource_defines = f'/d "{define}"' + (' /d "_AFXDLL"' if project.mfc else "")
    lines += [f"# ADD {base}RSC /l 0x409 {resource_defines}" for base in ("BASE ", "")]
    lines += [f'RSC_PROJ=/l 0x409 /fo"$(INTDIR)/{name}.res" {resource_defines} ' for name in resources]
    lines += ["BSC32=bscmake.exe", "# ADD BASE BSC32 /nologo", "# ADD BSC32 /nologo"]
    lines += [f'BSC32_FLAGS=/nologo /o"$(OUTDIR)/{project.name}.bsc" ', "BSC32_SBRS= \\", "\t"]

    if static:
        tool, flags = "LIB32", f'/nologo /out:"{out}/{project.output}"'
        lines += ["LIB32=link.exe -lib", "# ADD BASE LIB32 /nologo", f"# ADD LIB32 {flags}"]
    else:
        tool = "LINK32"
        libraries = linker_libraries(project, config)
        options, end = linker_options(project, config)
        names = f'/out:"{out}/{project.output}"'
        names += f' /implib:"{out}/{project.name}.lib"' if project.kind == DYNAMIC_LIBRARY else ""
        custom = f'{names} /libpath:"3rdparty\\dx5\\lib" /OPT:REF'
        full = " ".join([libraries, "/nologo"] + options + end)
        flags = " ".join([libraries, "/nologo"] + options)
        flags += f' /incremental:{"yes" if debug else "no"} /pdb:"$(OUTDIR)/{project.name}.pdb" ' + " ".join(end)
        flags += f' /def:".\\{definition[0]}"' if definition else ""
        flags += f" {custom}"
        lines += ["LINK32=link.exe", f"# ADD BASE LINK32 {full}", f"# ADD LINK32 {full} {custom}"]
    lines += wrap(f"{tool}_FLAGS={flags} ")
    if definition:
        lines += ["DEF_FILE= \\", f'\t".\\{definition[0]}"']
    inputs = [f'"$(INTDIR)\\{name}"' for name in built]
    inputs += [f'"$(OUTDIR)\\{name}.lib"' for name in project.depends]
    lines += [f"{tool}_OBJS= \\"] + [f"\t{name} \\" for name in inputs[:-1]] + [f"\t{inputs[-1]}", ""]
    lines += [
        f'{target} : "$(OUTDIR)" $(DEF_FILE) $({tool}_OBJS)',
        f"    $({tool}) @<<",
        f"  $({tool}_FLAGS) $({tool}_OBJS)",
        "<<",
        "",
    ]
    return lines


def source_section(project, source):
    stem = Path(source.replace("\\", "/")).stem
    lines = [RULE, "# Begin Source File", "", f"SOURCE=.\\{source}"]
    if source.endswith(".cpp"):
        lines += ["", f'"$(INTDIR)\\{stem}.obj" : $(SOURCE) "$(INTDIR)"', "   $(CPP) $(CPP_PROJ) $(SOURCE)", ""]
    elif source.endswith(".rc"):
        folder = source.rpartition("\\")[0]
        lines += [""]
        for keyword, config in (("IF", "Release"), ("ELSEIF", "Debug")):
            defines = f'/d "{"_DEBUG" if config == "Debug" else "NDEBUG"}"' + (' /d "_AFXDLL"' if project.mfc else "")
            lines += [
                condition(project, keyword, config),
                "",
                "",
                f'"$(INTDIR)\\{stem}.res" : $(SOURCE) "$(INTDIR)"',
                f'   $(RSC) /l 0x409 /fo"$(INTDIR)/{stem}.res" /i "{folder}" {defines} $(SOURCE)',
                "",
                "",
            ]
        lines += ["!ENDIF "]
    else:
        lines += ["", condition(project, "IF", "Release"), "", condition(project, "ELSEIF", "Debug"), "", "!ENDIF "]
    return lines + ["", "# End Source File"]


def dependency_section(project, name):
    lines = [RULE, "# Begin Project Dependency", "", f'# Project_Dep_Name "{name}"', ""]
    for keyword, config in (("IF", "Release"), ("ELSEIF", "Debug")):
        lines += [
            condition(project, keyword, config),
            "",
            f'"{name} - Win32 {config}" : ',
            f'   $(MAKE) /$(MAKEFLAGS) /F ".\\isle.mak" CFG="{name} - Win32 {config}" ',
            "",
        ]
    return lines + ["!ENDIF ", "", "# End Project Dependency"]


def generate():
    all_projects = projects()
    configurations = [(p, config) for p in all_projects for config in ("Release", "Debug")]
    default = all_projects[0].configuration("Release")

    lines = [
        "# Microsoft Developer Studio Generated NMAKE File, Format Version 4.20",
        "# ** DO NOT EDIT **",
        "",
    ]
    lines += [f"# TARGTYPE {name} {number}" for name, number in (APPLICATION, DYNAMIC_LIBRARY, STATIC_LIBRARY)]
    lines += ["", '!IF "$(CFG)" == ""', f"CFG={default}"]
    lines += [f"!MESSAGE No configuration specified.  Defaulting to {default}.", "!ENDIF ", ""]
    checks = [f'"$(CFG)" != "{p.configuration(config)}"' for p, config in configurations]
    lines += [("!IF " if i == 0 else " ") + check + " &&\\" for i, check in enumerate(checks[:-1])]
    lines += [" " + checks[-1]]
    lines += [
        '!MESSAGE Invalid configuration "$(CFG)" specified.',
        "!MESSAGE You can specify a configuration when running NMAKE on this makefile",
        "!MESSAGE by defining the macro CFG on the command line.  For example:",
        "!MESSAGE ",
        f'!MESSAGE NMAKE /f "isle.mak" CFG="{default}"',
        "!MESSAGE ",
        "!MESSAGE Possible choices for configuration are:",
        "!MESSAGE ",
    ]
    lines += [f'!MESSAGE "{p.configuration(config)}" (based on {p.kind[0]})' for p, config in configurations]
    lines += ["!MESSAGE ", "!ERROR An invalid configuration is specified.", "!ENDIF ", ""]
    lines += ['!IF "$(OS)" == "Windows_NT"', "NULL=", "!ELSE ", "NULL=nul", "!ENDIF "]
    lines += [RULE, "# Begin Project", f'# PROP Target_Last_Scanned "{default}"', ""]
    for i, (project, config) in enumerate(configurations):
        lines += configuration_section(project, config, i == 0)
    lines += ["!ENDIF ", ""]
    for project in all_projects:
        lines += [RULE, "# Begin Target", ""]
        lines += [f'# Name "{project.configuration(config)}"' for config in ("Release", "Debug")]
        lines += ["", condition(project, "IF", "Release"), "", condition(project, "ELSEIF", "Debug"), "", "!ENDIF ", ""]
        for source in project.sources:
            lines += source_section(project, source)
        for name in project.depends:
            lines += dependency_section(project, name)
        lines += ["# End Target"]
    lines += ["# End Project", RULE]
    return "\r\n".join(lines) + "\r\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="only report whether isle.mak is up to date")
    args = parser.parse_args()

    content = generate().encode("ascii")
    if args.check:
        if not MAKEFILE.exists() or MAKEFILE.read_bytes() != content:
            print("isle.mak is out of date: run python3 tools/gen_msdev_project.py")
            return 1
        return 0
    MAKEFILE.write_bytes(content)
    return 0


if __name__ == "__main__":
    sys.exit(main())
