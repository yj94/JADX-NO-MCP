#!/usr/bin/env python3
"""
JADX AI Analyzer — Java/Android 逆向辅助工具
===============================
安全人员结合 JADX + AI 分析 APK、XAPK、JAR、AAR、DEX、CLASS、ZIP、SMALI 等 Java 字节码的集成工具。
功能: 反编译导出 + SO 调用链分析 + 安全风险合规检查

用法:
    python jadx_ai_analyzer.py              # 启动 GUI (默认)
    python jadx_ai_analyzer.py target.apk   # CLI 模式 (也支持 .xapk/.jar/.aar/.dex/.class/.zip/.smali)
    python jadx_ai_analyzer.py -h           # 帮助
"""

import os, sys, subprocess, re, json, base64, argparse, platform, shutil, struct, threading, queue, textwrap, zipfile, time
from pathlib import Path
from xml.etree import ElementTree as ET
from datetime import datetime

# Packer signatures adapted from ApkCheckPack doc/apkpackdata.json.
PACKER_RULES = json.loads('{"360\\u52a0\\u56fa":{"sopath":["assets/libjiagu.so"],"soname":["libjiagu.so","libjgdtc.so","libjgdtc_a64.so","libjgdtc_art.so","libjgdtc_x64.so","libjgdtc_x86.so","libjiagu.so","libjiagu_a64.so","libjiagu_art.so","libjiagu_ls.so","libjiagu_x64.so","libjiagu_x86.so","libprotectClass.so","libSafeManageService.so"],"other":["assets/.appkey"],"soregex":["libjiagu\\\\_...\\\\.so","libjgdtc\\\\_...\\\\.so"]},"APKProtect":{"sopath":[],"soname":["libAPKProtect.so"],"other":[],"soregex":[]},"apktoolplus":{"sopath":["lib/armeabi/libapktoolplus_jiagu.so"],"soname":["libapktoolplus_jiagu.so"],"other":["assets/jiagu_data.bin","assets/sign.bin"],"soregex":[]},"CFCA\\u52a0\\u56fa":{"sopath":[],"soname":["libbasec.so","libbasec_x86.so","libsecenh.so","libsecenh_a64.so","libsecenh_x86.so"],"other":["my_classes.jar"],"soregex":[]},"DexProtect\\u52a0\\u56fa":{"sopath":[],"soname":[],"other":["assets/classes.dex.dat","dp.arm-v7.so.dat","dp.arm.so.dat"],"soregex":[]},"OPPO\\u5e94\\u7528\\u52a0\\u56fa":{"sopath":[],"soname":["OPPOProtect.so","OPPOProtect2019.so"],"other":[],"soregex":["OPPOProtect\\\\d\\\\d\\\\d\\\\d\\\\.so"]},"OPPO\\u5b89\\u5168\\u68c0\\u6d4bSDK":{"sopath":["jni/arm64-v8a/libomesStdSco.so","jni/armeabi-v7a/libomesStdSco.so","jni/x86/libomesStdSco.so","jni/x86_64/libomesStdSco.so"],"soname":["libomesStdSco.so"],"other":[],"soregex":[]},"UU\\u5b89\\u5168\\u52a0\\u56fa":{"sopath":["assets/libuusafe.jar.so","assets/libuusafe.so","lib/armeabi/libuusafeempty.so"],"soname":["libuusafe.jar.so","libuusafe.so","libuusafeempty.so"],"other":[],"soregex":[]},"\\u4e2d\\u56fd\\u79fb\\u52a8\\u52a0\\u56fa":{"sopath":["lib/armeabi/libcmvmp.so","lib/armeabi/libmogosec_dex.so","lib/armeabi/libmogosec_sodecrypt.so","lib/armeabi/libmogosecurity.so"],"soname":["libcmvmp.so","libmogosec_dex.so","libmogosec_sodecrypt.so","libmogosecurity.so","ibmogosecurity.so"],"other":["assets/mogosec_classes","assets/mogosec_data","assets/mogosec_dexinfo","assets/mogosec_march"],"soregex":[]},"\\u51e0\\u7ef4\\u5b89\\u5168":{"sopath":["lib/armeabi/kdpdata.so","lib/armeabi/libkdp.so","lib/armeabi/libkwscmm.so","lib/arm64-v8a/libkadp.so","lib/arm64-v8a/libkiwi_dumper.so","lib/arm64-v8a/libkiwicrash.so","lib/arm64-v8a/libKwProtectSDK.so","lib/arm64-v8a/libkwdataenc.so"],"soname":["kdpdata.so","libkdp.so","libkwscmm.so","libkwscr.so","libkwslinker.so","libkadp.so","libkiwi_dumper.so","libkiwicrash.so","libKwProtectSDK.so","libkwdataenc.so"],"other":["assets/dex.dat"],"soregex":[]},"\\u542f\\u660e\\u661f\\u8fb0":{"sopath":[],"soname":["libvenSec.so","libvenustech.so"],"other":[],"soregex":[]},"\\u5a1c\\u8fe6\\u52a0\\u56fa":{"sopath":[],"soname":["libchaosvmp.so","libddog.so","libfdog.so","libhdog.so"],"other":[],"soregex":["lib.dog\\\\.so"]},"\\u5a1c\\u8fe6\\u52a0\\u56fa\\uff08\\u4f01\\u4e1a\\u7248\\uff09":{"sopath":[],"soname":["libedog.so"],"other":[],"soregex":[]},"\\u5a1c\\u8fe6\\u52a0\\u56fa\\uff08\\u5f00\\u53d1\\u8005\\u8bd5\\u7528\\u7248-VMP\\uff09":{"sopath":[],"soname":["libvdog-x86.so","libvdog.so"],"other":[],"soregex":["libvdog\\\\-...\\\\.so"]},"\\u5a1c\\u8fe6\\u52a0\\u56fa\\uff08\\u65b0\\u72482022\\uff09":{"sopath":["lib/armeabi/libxloader.so","lib/armeabi-v7a/libxloader.so","lib/arm64-v8a/libxloader.so"],"soname":["libxloader.so"],"other":["assets/maindata/fake_classes.dex"],"soregex":[]},"\\u6886\\u6886\\u5b89\\u5168\\uff08\\u4f01\\u4e1a\\u7248\\uff09":{"sopath":[],"soname":["libDexHelper-x86.so","libDexHelper.so"],"other":[],"soregex":["libDexHelper\\\\-...\\\\.so"]},"\\u6886\\u6886\\u5b89\\u5168\\uff08\\u514d\\u8d39\\u7248\\uff09":{"sopath":["lib/armeabi/libSecShell-x86.so","lib/armeabi/libSecShell.so"],"soname":["libSecShell_art.so","libSecShell.so","libSecShel1.so","libsecexe.so","libsecmain.so"],"other":["assets/secData0.jar"],"soregex":[]},"\\u6886\\u6886\\u5b89\\u5168\\uff08\\u5b9a\\u5236\\u7248\\uff09":{"sopath":["lib/armeabi/DexHelper.so"],"soname":["DexHelper.so"],"other":["assets/classes.jar"],"soregex":[]},"\\u6d77\\u4e91\\u5b89\\u52a0\\u56fa":{"sopath":["lib/armeabi/libitsec.so"],"soname":["libitsec.so"],"other":["assets/itse"],"soregex":[]},"\\u6df1\\u76fe\\u5b89\\u5168\\u52a0\\u56fa\\uff08Virbox Protector\\uff09":{"sopath":[],"soname":["ibvirbox32.so","libvirbox64.so"],"other":[],"soregex":["libvirbox..\\\\.so"]},"\\u7231\\u52a0\\u5bc6":{"sopath":["assets/ijm_lib/armeabi/libexec.so","assets/ijm_lib/X86/libexec.so","lib/armeabi/libexecmain.so"],"soname":["libexecmain.so","libexec.so"],"other":["assets/af.bin","assets/signed.bin","ijiami.dat"],"soregex":[]},"\\u7231\\u52a0\\u5bc63\\u4ee3\\u58f3":{"sopath":[],"soname":["libexecv3.so"],"other":["assets/ijiami3.ajm"],"soregex":[]},"\\u7231\\u52a0\\u5bc65\\u4ee3\\u58f3":{"sopath":["assets/libijmDataEncryption.so"],"soname":["libijmDataEncryption.so"],"other":["assets/IJMDal.Data"],"soregex":[]},"\\u7231\\u52a0\\u5bc6\\u4f01\\u4e1a\\u7248":{"sopath":[],"soname":[],"other":["assets/ijiami.ajm"],"soregex":[]},"\\u73ca\\u745a\\u7075\\u5fa1":{"sopath":["assets/libreincp.so","assets/libreincp_x86.so"],"soname":["libreincp.so","libreincp_x86.so"],"other":[],"soregex":["libreincp\\\\_...\\\\.so"]},"\\u745e\\u661f\\u52a0\\u56fa":{"sopath":[],"soname":["librsprotect.so"],"other":[],"soregex":[]},"\\u767e\\u5ea6\\u52a0\\u56fa":{"sopath":["lib/armeabi/libbaiduprotect.so"],"soname":["libbaiduprotect.so","libbaiduprotect_art.so","libbaiduprotect_x86.so"],"other":["assets/baiduprotect.jar","assets/baiduprotect1.jar"],"soregex":[]},"\\u76db\\u5927\\u52a0\\u56fa":{"sopath":[],"soname":["libapssec.so"],"other":[],"soregex":[]},"\\u7f51\\u6613\\u6613\\u76fe":{"sopath":[],"soname":["libnesec.so"],"other":[],"soregex":[]},"\\u7f51\\u79e6\\u52a0\\u56fa\\uff08\\u56fd\\u4fe1\\u7075\\u901a\\uff09":{"sopath":[],"soname":["libnqshield.so"],"other":[],"soregex":[]},"\\u817e\\u8bafBugly":{"sopath":["lib/arm64-v8a/libBugly.so"],"soname":["libBugly.so"],"other":[],"soregex":[]},"\\u817e\\u8baf\\u4e50\\u56fa\\uff08VMP\\uff09":{"sopath":["lib/arm64-v8a/libxgVipSecurity.so","lib/armeabi-v7a/libxgVipSecurity.so"],"soname":["libxgVipSecurity.so"],"other":[],"soregex":[]},"\\u817e\\u8baf\\u4e50\\u56fa\\uff08\\u65e7\\u7248\\uff09":{"sopath":["lib/armeabi/libshella-xxxx.so","lib/armeabi/libshellx-xxxx.so"],"soname":["liblegudb.so","libshel1x.so","libshell.so","libshella-2.10.2.3.so","libshella-2.9.0.2.so","libshella-4.1.0.15.so","libshella-4.1.0.19.so","libshella.so","libshellx.so","libtup.so"],"other":["lib/armeabi/mix.dex","lib/armeabi/mixz.dex","tencent_stub"],"soregex":["libshella\\\\-\\\\d+\\\\.\\\\d+\\\\.\\\\d+\\\\.\\\\d+\\\\.so","libWSSec(V?)\\\\.so"]},"\\u817e\\u8baf\\u4e91\\u52a0\\u56fa":{"sopath":["assets/libshellx-super.2021.so","lib/armeabi/libshell-super.2019.so","lib/armeabi/libshell-super.2020.so","lib/armeabi/libshell-super.2021.so"],"soname":["libshell-super.2019.so","libshellx-super.2021.so"],"other":["tencent_sub"],"soregex":["libshellx\\\\-super\\\\.\\\\d+\\\\.so","libshell\\\\-super\\\\.\\\\d+\\\\.so","libshell\\\\-superv(.*)\\\\.\\\\d{4}\\\\.so"]},"\\u817e\\u8baf\\u4e91\\u79fb\\u52a8\\u5e94\\u7528\\u5b89\\u5168":{"sopath":[],"soname":[],"other":["0000000lllll.dex","00000olllll.dex","000O00ll111l.dex","00O000ll111l.dex","0OO00l111l1l","o0oooOO0ooOo.dat"],"soregex":[]},"\\u817e\\u8baf\\u4e91\\u79fb\\u52a8\\u5e94\\u7528\\u5b89\\u5168\\uff08\\u817e\\u8baf\\u5fa1\\u5b89\\u5168\\uff09":{"sopath":[],"soname":["libBugly-yaq.so","libshell-super.2019.so","libshellx-super.2019.so","libzBugly-yaq.so"],"other":["000000011111.dex","000000111111.dex","000001111111","00000o11111.dex","o0ooo000oo0o.dat","t86","tosprotection","tosversion"],"soregex":[]},"\\u817e\\u8baf\\u52a0\\u56fa":{"sopath":[],"soname":["libshell.so"],"other":[],"soregex":[]},"\\u817e\\u8baf\\u624b\\u6e38\\u52a0\\u56fa":{"sopath":[],"soname":["libtprt.so"],"other":[],"soregex":[]},"\\u817e\\u8baf\\u5fa1\\u5b89\\u5168":{"sopath":["assets/libtosprotection.armeabi-v7a.so","assets/libtosprotection.armeabi.so","assets/libtosprotection.x86.so","lib/armeabi/libtest.so","lib/armeabi/libTmsdk-xxx-mfr.so"],"soname":["libtosprotection.armeabi-v7a.so","libtosprotection.armeabi.so","libtosprotection.x86.so"],"other":["assets/tosversion"],"soregex":["libtosprotection\\\\..+\\\\.so"]},"\\u86ee\\u7280\\u52a0\\u56fa":{"sopath":["assets/mxsafe/arm64-v8a/libdSafeShell.so","assets/mxsafe/x86_64/libdSafeShell.so","assets/mx/lib/arm64-v8a/libmxacc.so","assets/mx/lib/x86_64/libmxacc.so"],"soname":["libdSafeShell.so","libmxacc.so","libmanxi.so"],"other":["assets/mxsafe.config","assets/mxsafe.data","assets/mxsafe.jar"],"soregex":[]},"\\u901a\\u4ed8\\u76fe":{"sopath":[],"soname":["libNSaferOnly.so","libegis.so","libgeiri.so","libgeiri-x86.so"],"other":[],"soregex":[]},"\\u963f\\u91cc\\u4e91\\u52a0\\u56fa":{"sopath":[],"soname":["libdemolish.so","libdemolishdata.so"],"other":[],"soregex":[]},"\\u963f\\u91cc\\u52a0\\u56fa":{"sopath":["assets/armeabi/libzuma.so","assets/libpreverify1.so","assets/libzuma.so","assets/libzumadata.so"],"soname":["libzuma.so","libpreverify1.so","libmobisec.so","libsgmain.so","libsgsecuritybody.so"],"other":["aliprotect.dat"],"soregex":[]},"\\u963f\\u91cc\\u805a\\u5b89\\u5168":{"sopath":["assets/armeabi/libfakejni.so","assets/libpreverify1.so","assets/libzuma.so","assets/libzumadata.so"],"soname":["libdemolish.so","libdemolishdata.so","libfakejni.so","libmobisec.so","libpreverify1.so","libsgmain.so","libsgsecuritybody.so","libzumadata.so"],"other":["aliprotect.dat"],"soregex":[]},"\\u9876\\u50cf\\u79d1\\u6280":{"sopath":["lib/armeabi/libx3g.so","lib/arm64-v8a/libsys_misc.so"],"soname":["libx3g.so","libjni.so","libsys_misc.so"],"other":[],"soregex":[]},"google(play)\\u52a0\\u56fa":{"sopath":["lib/arm64-v8a/libpairipcore.so","lib/armeabi-v7a/libpairipcore.so","lib/x86_64/libpairipcore.so","lib/x86/libpairipcore.so"],"soname":["libpairipcore.so"],"other":[],"soregex":[]},"LIAPP\\u52a0\\u56fa":{"sopath":[],"soname":[],"other":["assets/LIAPP.ini","assets/pkgInfo.txt"],"soregex":["com\\\\..+UnityDataAssetPack.+\\\\.apk$","com\\\\..+AddressablesAssetPack.+\\\\.apk$"]},"XAPK\\u5185\\u5d4c":{"sopath":[],"soname":[],"other":[],"soregex":["config\\\\..+\\\\.apk$","com\\\\..+\\\\..+\\\\.apk$"]},"appguard.us\\u52a0\\u56fa":{"sopath":["lib/arm64-v8a/libAppGuard.so","lib/arm64-v8a/libdiresu.so"],"soname":["libloader.so","libAppGuard.so","libAppGuard-x86.so","libdiresu.so"],"other":[],"soregex":[],"jclass":["AppGuard$IOnLoadInformation","AppGuard$VersionInformation","Lcom/nhnent/appguard/AppGuard"]},"G-Presto\\u52a0\\u56fa":{"sopath":["lib/arm64-v8a/libATG_L.so"],"soname":["libATG_D.so","libATG_H.so","libATG_L.so"],"other":["assets/ATG_E.sec","assets/ATG_E_x64.sec","assets/ATG_E_x86.sec","assets/ATG_E_x86_64.sec"],"soregex":[],"jclass":["Lcom/bishopsoft/Presto","Presto_Init","ATG_H init"]},"\\u80fd\\u4fe1\\u5b89\\u79d1\\u6280":{"sopath":[],"soname":["libzprotect.so"],"other":[],"soregex":[]},"\\u672a\\u77e5\\u5382\\u5546":{"sopath":[],"soname":["libapk-protect.so"],"other":[],"soregex":[]}}')

# 支持的文件扩展名 (JADX 可反编译的全部 Java/Android 类型)
SUPPORTED_EXTS = {'.apk', '.jar', '.aar', '.dex', '.class', '.zip', '.xapk', '.smali'}
# 仅 APK 类文件才有的特性 (Manifest, lib/, 加固检测等)
APK_LIKE_EXTS = {'.apk', '.xapk', '.zip'}
# 纯 Java 字节码类型: 优先用 CFR (bin/cfr.jar) 反编译，比 JADX 快得多且结果更干净
CFR_PREFERRED_EXTS = {'.jar', '.class'}
# 可选反编译器: auto=jar/class 优先 CFR 退 JADX; cfr=强制 CFR(失败退 JADX); jadx=始终 JADX
DECOMPILER_CHOICES = ('auto', 'cfr', 'jadx')

class AnalysisStopped(Exception):
    pass

def _format_duration(seconds):
    seconds = int(max(0, round(seconds)))
    h, rem = divmod(seconds, 3600)
    m, s = divmod(rem, 60)
    if h:
        return f'{h}h {m}m {s}s'
    if m:
        return f'{m}m {s}s'
    return f'{s}s'

# ──────────────────────────────────────────────
# ELF Parser (无第三方依赖，解析 32/64 位 SO)
# ──────────────────────────────────────────────

class ELFParser:
    """轻量 ELF 解析器，提取导入/导出符号表"""

    # ELF section types
    SHT_SYMTAB = 2
    SHT_DYNSYM = 11
    SHT_STRTAB = 3

    # Symbol binding
    STB_GLOBAL = 1
    STB_WEAK   = 2

    # Special section index
    SHN_UNDEF = 0
    SHN_ABS   = 0xFFF1
    SHN_COMMON = 0xFFF2

    class ELF32:
        EHDR = '<4sB5x8s'  # e_ident[16] rest
        EHDR_FMT = 'HHI'
        SHDR_FMT = '10I'
        SYM_FMT  = '3I2BH'  # name, value, size, info, other, shndx

    class ELF64:
        SHDR_FMT = 'IIQQQQIIQQ'  # sh_name+type + flags+addr+offset+size + link+info + addralign+entsize (64B)
        SYM_FMT  = 'IBBH2Q'  # name, info, other, shndx, value, size

    def __init__(self, so_path):
        self.path = so_path
        self.name = os.path.basename(so_path)
        self.imports = []
        self.exports = []
        self.symbols = []
        self._sections = []
        self._is_64 = False
        self._endian = '<'
        self._machine = 0
        self._raw = b''
        self._parse()

    def _parse(self):
        try:
            with open(self.path, 'rb') as f:
                data = f.read()
        except Exception:
            return

        if data[:4] != b'\x7fELF':
            return

        self._is_64 = data[4] == 2
        self._endian = '<' if data[5] == 1 else '>'

        try:
            if self._is_64:
                self._parse_64(data, self._endian)
            else:
                self._parse_32(data, self._endian)
        except Exception:
            pass
        # 解析完成后释放原始字节流引用 (data 出作用域后由 GC 回收)
        self._raw = b''

    def _parse_32(self, data, e):
        e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags, e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = \
            struct.unpack_from(e + 'HHI' + 'I' * 4 + 'H' * 6, data, 16)

        self._machine = e_machine

        if e_shstrndx >= e_shnum:
            return
        shstrtab_off = e_shoff + e_shstrndx * e_shentsize
        sh_name_entries = struct.unpack_from(e + self.ELF32.SHDR_FMT, data, shstrtab_off)
        shstrtab_off_file = sh_name_entries[4]  # sh_offset
        shstrtab_size = sh_name_entries[5]

        sections = []
        for i in range(e_shnum):
            sh_off = e_shoff + i * e_shentsize
            s = struct.unpack_from(e + self.ELF32.SHDR_FMT, data, sh_off)
            name_start = shstrtab_off_file + s[0]
            name = self._read_cstr(data, name_start, shstrtab_off_file + shstrtab_size - name_start)
            # s[0]=name, s[1]=type, s[2]=flags, s[3]=addr, s[4]=offset, s[5]=size
            sections.append({'name': name, 'type': s[1], 'flags': s[2], 'addr': s[3],
                             'offset': s[4], 'size': s[5], 'entsize': s[9]})

        self._sections = sections
        self._extract_symbols(data, e, sections, is_64=False)

    def _parse_64(self, data, e):
        # ELF64 header — positions from elf.h
        e_type, e_machine = struct.unpack_from(e + 'HH', data, 16)
        e_version = struct.unpack_from(e + 'I', data, 20)[0]
        e_entry, e_phoff, e_shoff = struct.unpack_from(e + 'QQQ', data, 24)
        e_flags, e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = \
            struct.unpack_from(e + 'IHHHHHH', data, 48)

        self._machine = e_machine

        # Get section name string table
        if e_shstrndx >= e_shnum:
            return
        shstrtab_off = e_shoff + e_shstrndx * e_shentsize
        sh_name_entries = struct.unpack_from(e + self.ELF64.SHDR_FMT, data, shstrtab_off)
        shstrtab_addr = sh_name_entries[4]  # sh_offset

        sections = []
        for i in range(e_shnum):
            sh_off = e_shoff + i * e_shentsize
            s = struct.unpack_from(e + self.ELF64.SHDR_FMT, data, sh_off)
            name_start = shstrtab_addr + s[0]
            name = self._read_cstr(data, name_start, 64)
            # s[0]=name, s[1]=type, s[2]=flags(64), s[3]=addr(64), s[4]=offset(64), s[5]=size(64)
            sections.append({'name': name, 'type': s[1], 'flags': s[2], 'addr': s[3],
                             'offset': s[4], 'size': s[5], 'entsize': s[9]})

        self._sections = sections
        self._extract_symbols(data, e, sections, is_64=True)

    def _read_cstr(self, data, offset, max_len=256):
        end = data.find(b'\x00', offset, offset + max_len)
        if end == -1:
            end = offset + max_len
        try:
            return data[offset:end].decode('utf-8', errors='replace')
        except Exception:
            return f'<elf_str_{offset}>'

    def _extract_symbols(self, data, e, sections, is_64):
        symtab = dynsym = None
        dynstr_addr = 0
        dynstr_size = 0

        for sec in sections:
            if sec['type'] == self.SHT_DYNSYM:
                dynsym = sec
            elif sec['name'] == '.dynstr' and sec['type'] == self.SHT_STRTAB:
                dynstr_addr = sec['offset']
                dynstr_size = sec['size']

        if not dynsym or not dynstr_addr:
            return

        sym_size = 24 if is_64 else 16
        entry_size = dynsym['entsize'] if dynsym['entsize'] != 0 else sym_size
        n_syms = dynsym['size'] // entry_size

        for i in range(n_syms):
            off = dynsym['offset'] + i * entry_size
            if off + sym_size > len(data):
                break

            if is_64:
                st_name, st_info, st_other, st_shndx, st_value, st_size = \
                    struct.unpack_from(e + self.ELF64.SYM_FMT, data, off)
            else:
                st_name, st_value, st_size, st_info, st_other, st_shndx = \
                    struct.unpack_from(e + self.ELF32.SYM_FMT, data, off)

            # Only care about function symbols (STT_FUNC = 2) and STT_NOTYPE = 0
            st_type = st_info & 0xF
            st_bind = st_info >> 4

            if st_type not in (0, 2):  # NOTYPE or FUNC
                continue

            name = self._read_cstr(data, dynstr_addr + st_name, dynstr_size - st_name) if st_name else ''

            if st_shndx == self.SHN_UNDEF:
                # Imported symbol
                if name:
                    self.imports.append((name, st_bind))
                    self.symbols.append({
                        'name': name, 'bind': st_bind, 'type': st_type,
                        'shndx': st_shndx, 'value': st_value, 'size': st_size,
                        'kind': 'import',
                    })
            else:
                # Exported symbol
                if name:
                    self.exports.append((name, st_bind))
                    self.symbols.append({
                        'name': name, 'bind': st_bind, 'type': st_type,
                        'shndx': st_shndx, 'value': st_value, 'size': st_size,
                        'kind': 'export',
                    })


# ──────────────────────────────────────────────
# SO 分析结果
# ──────────────────────────────────────────────

class SOAnalysis:
    """单个 .so 文件的调用链分析结果"""

    def __init__(self, so_path):
        self.path = so_path
        self.name = os.path.basename(so_path)
        self.arch = self._detect_arch()
        self.imports = []   # 外部调用
        self.exports = []   # 导出函数
        self.jni_functions = []  # JNI 回调 (Java_xxx)
        self.dangerous_imports = []  # 危险系统调用
        self.unanalyzable = []  # 无法静态分析的调用 (dlopen/dlsym/syscall)
        self.symbols = []
        self.export_symbols = {}
        self.jni_details = []
        self.embedded_urls = []
        self.embedded_ips = []

        self._analyze()

    def _detect_arch(self):
        path_parts = [p.lower() for p in Path(self.path).parts]
        path_text = '/'.join(path_parts)
        name = self.name.lower()

        if 'x86_64' in path_parts or 'x86_64' in name:
            return 'x86_64'
        if 'x86' in path_parts or name.startswith('x86') or '/x86/' in path_text:
            return 'x86'
        if 'arm64-v8a' in path_parts or 'arm64' in name or 'aarch64' in name:
            return 'arm64-v8a'
        if 'armeabi-v7a' in path_parts or 'armeabi' in path_parts or 'arm' in name:
            return 'armeabi-v7a'
        return 'unknown'

    def _arch_from_machine(self, machine):
        """ELF e_machine → 可读架构名"""
        M = {
            0x02: 'sparc', 0x03: 'x86', 0x08: 'mips', 0x14: 'powerpc',
            0x28: 'arm', 0x2A: 'superh', 0x32: 'ia-64', 0x3E: 'x86_64',
            0xB7: 'arm64', 0xF3: 'riscv', 0xF7: 'bpf',
        }
        return M.get(machine, f'machine-0x{machine:x}')

    def _analyze(self):
        # 1. ELF 符号提取
        elf = ELFParser(self.path)
        self.imports = [n for n, _ in elf.imports]
        self.exports = [n for n, _ in elf.exports]
        self.symbols = elf.symbols
        self.export_symbols = {
            s['name']: s for s in self.symbols
            if s.get('kind') == 'export' and s.get('name')
        }

        # arch fallback: 文件名不匹配时用 e_machine
        if self.arch == 'unknown':
            self.arch = self._arch_from_machine(elf._machine)

        # 2. JNI 函数识别
        self.jni_functions = [n for n in self.exports if n.startswith('Java_')]
        self.jni_details = [self._build_jni_detail(n) for n in self.jni_functions]

        # 3. 危险导入识别
        danger_keywords = ['ptrace', 'syscall', 'dlopen', 'dlsym', 'dlinfo',
                          'fork', 'exec', 'system', 'popen', 'memfd_create']
        self.dangerous_imports = [n for n in self.imports
                                  if any(kw in n.lower() for kw in danger_keywords)]

        # 4. 不可分析调用标记
        unanalyzable_keywords = ['dlopen', 'dlsym', 'dlsym', 'JNI_OnLoad',
                                 'GetMethodID', 'GetStaticMethodID',
                                 'FindClass', 'NewObject', 'CallObjectMethod']
        self.unanalyzable = [n for n in self.imports
                              if any(kw in n.lower() for kw in unanalyzable_keywords)]

        # 5. strings 提取内嵌 URL/IP (流式，不缓存全部输出)
        url_pat = re.compile(r'https?://[^\x00-\x1f\x7f\s"\'<>]{4,}')
        ip_pat = re.compile(r'\b\d{1,3}(?:\.\d{1,3}){3}(?::\d{2,5})?\b')
        urls_set = set()
        ips_set = set()
        try:
            proc = subprocess.Popen(
                ['strings', self.path],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                text=True, encoding='utf-8', errors='replace', bufsize=1,
            )
            try:
                for line in proc.stdout:
                    for u in url_pat.findall(line):
                        urls_set.add(u)
                    for ip in ip_pat.findall(line):
                        ips_set.add(ip)
                proc.wait(timeout=30)
            finally:
                if proc.stdout:
                    proc.stdout.close()
                try:
                    proc.kill()
                except Exception:
                    pass
            self.embedded_urls = list(urls_set)
            # Filter out obviously non-IP matches
            self.embedded_ips = [ip for ip in ips_set
                                 if all(int(o) <= 255 for o in ip.split(':')[0].split('.'))]
        except Exception:
            self.embedded_urls = []
            self.embedded_ips = []


    def _build_jni_detail(self, name):
        sym = self.export_symbols.get(name, {})
        java_class, java_method = self._decode_jni_name(name)
        return {
            'name': name,
            'java_class': java_class,
            'java_method': java_method,
            'address': sym.get('value', 0),
            'size': sym.get('size', 0),
        }

    @staticmethod
    def _decode_jni_name(name):
        if not name.startswith('Java_'):
            return '', ''
        body = name[5:]
        parts = body.rsplit('_', 1)
        if len(parts) != 2:
            return body.replace('_', '.'), ''
        cls, method = parts
        return cls.replace('_', '.'), method

    @property
    def summary(self):
        return {
            'name': self.name,
            'arch': self.arch,
            'exports_count': len(self.exports),
            'jni_count': len(self.jni_functions),
            'imports_count': len(self.imports),
            'dangerous_imports_count': len(self.dangerous_imports),
            'unanalyzable_count': len(self.unanalyzable),
            'urls_count': len(self.embedded_urls),
        }

    def to_markdown(self, indent=0):
        pfx = '  ' * indent
        lines = [
            f'{pfx}### {self.name}  (`{self.arch}`)\n',
            f'{pfx}- 导出函数: {len(self.exports)} 个',
            f'{pfx}- JNI 回调: {len(self.jni_functions)} 个',
            f'{pfx}- 外部导入: {len(self.imports)} 个',
        ]
        if self.jni_functions:
            lines.append(f'{pfx}- JNI 函数列表:')
            for fn in self.jni_functions[:20]:
                lines.append(f'{pfx}  - `{fn}`')
            if len(self.jni_functions) > 20:
                lines.append(f'{pfx}  - ...等 {len(self.jni_functions)} 个')
        if self.dangerous_imports:
            lines.append(f'{pfx}- ⚠️ 危险导入:')
            for fn in self.dangerous_imports:
                lines.append(f'{pfx}  - `{fn}`')
        if self.unanalyzable:
            lines.append(f'{pfx}- 🔴 **无法静态分析**:')
            for fn in self.unanalyzable:
                lines.append(f'{pfx}  - `{fn}` → 需 AI 动态分析')
        if self.embedded_urls:
            for u in self.embedded_urls[:5]:
                lines.append(f'{pfx}- URL: `{u}`')
        return '\n'.join(lines)


# ──────────────────────────────────────────────
# APK Analyzer Core
# ──────────────────────────────────────────────

# ── CFG 辅助函数 (tree-sitter) ──────

def _find_method_decls(root_node, source_lines):
    """从 tree-sitter AST 中提取 method_name→节点 映射"""
    result = {}
    def walk(node):
        if node.type == 'method_declaration':
            name_node = _node_child_by_field(node, 'name')
            cls_node = _find_parent_class(node)
            if name_node:
                mname = _node_source(name_node, source_lines)
                cname = _node_source(cls_node, source_lines) if cls_node else '?'
                result[f'{cname}.{mname}'] = node
        for c in node.children:
            walk(c)
    walk(root_node)
    return result

def _node_child_by_field(node, field_name):
    """tree-sitter node child by field name (兼容 API)"""
    try:
        return node.child_by_field_name(field_name)
    except Exception:
        for c in node.children:
            if hasattr(c, 'field_name') and c.field_name == field_name:
                return c
    return None

def _node_field_text(node, field, lines):
    c = _node_child_by_field(node, field)
    return _node_source(c, lines) if c else ''

def _node_source(node, lines):
    if node is None:
        return ''
    try:
        start = node.start_point[0]
        end = node.end_point[0]
        if start == end:
            return lines[start][node.start_point[1]:node.end_point[1]].strip()
        parts = []
        parts.append(lines[start][node.start_point[1]:])
        for i in range(start + 1, end):
            parts.append(lines[i])
        parts.append(lines[end][:node.end_point[1]])
        return ' '.join(p.strip() for p in parts if p.strip())
    except Exception:
        return ''

def _find_parent_class(node):
    p = node.parent
    while p:
        if p.type == 'class_declaration':
            return _node_child_by_field(p, 'name')
        p = p.parent
    return None

# ═══════════════════════════════════

class APKAnalyzer:
    """APK / Java 逆向分析引擎 (支持 APK, JAR, AAR, DEX, CLASS)"""

    @staticmethod
    def _detect_file_type(path):
        ext = Path(path).suffix.lower()
        if ext in SUPPORTED_EXTS:
            return ext
        # 无后缀或未知后缀，尝试 zipfile 探测
        try:
            if zipfile.is_zipfile(path):
                with zipfile.ZipFile(path) as zf:
                    names = zf.namelist()
                    if any(n.endswith('.dex') for n in names):
                        return '.apk'
                    if any(n.endswith('.class') or n.endswith('.jar') for n in names):
                        return '.jar'
                    if any(n.startswith('res/') or n == 'AndroidManifest.xml' for n in names):
                        return '.apk'
                return '.zip'
        except Exception:
            pass
        return ext or '.unknown'

    def __init__(self, apk_path, output_dir=None, jadx_path=None,
                 decompiler='auto', cfr_path=None,
                 enable_smali=False, enable_scan=True, enable_so=True,
                 progress_callback=None, log_callback=None,
                 packer_confirm_callback=None, package_select_callback=None):
        self.apk_path = apk_path
        if not os.path.exists(apk_path):
            raise FileNotFoundError(f'文件不存在: {apk_path}')

        self.file_ext = self._detect_file_type(apk_path)
        self.is_apk_like = self.file_ext in APK_LIKE_EXTS

        self.apk_name = Path(apk_path).stem
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        base_dir = output_dir or 'export_for_ai'
        self.export_dir = os.path.join(base_dir, f'{self.apk_name}_{timestamp}')

        # JADX 输出结构: -d <dir> 会在 dir 下创建 sources/ resources/ lib/
        self.sources_dir = os.path.join(self.export_dir, 'sources')
        self.resources_dir = os.path.join(self.export_dir, 'resources')
        self.lib_dir = os.path.join(self.export_dir, 'lib')
        self.native_dir = os.path.join(self.export_dir, 'native_analysis')
        self._sec_dir = os.path.join(self.export_dir, 'security')

        # 选择反编译器: 仅接受 auto/cfr/jadx，非法值回退 auto
        self.decompiler = (decompiler or 'auto').strip().lower()
        if self.decompiler not in DECOMPILER_CHOICES:
            self.decompiler = 'auto'
        self.cfr_cmd = self._find_cfr(cfr_path)
        self.jadx_cmd = self._find_jadx(jadx_path)
        self.enable_smali = enable_smali
        self.enable_scan = enable_scan
        self.enable_so = enable_so

        self.progress_callback = progress_callback
        self.log_callback = log_callback
        self.packer_confirm_callback = packer_confirm_callback
        self.package_select_callback = package_select_callback
        self._selected_packages = None

        self.report = {
            'high_risks': [],
            'medium_risks': [],
            'low_risks': [],
            'findings': {},
            'native_summary': [],
        }
        self.so_analyses = []
        self.call_graph = {'methods': [], 'callers': {}, 'callees': {}, 'native_methods': [], 'total_calls': 0, 'loaded_libs': []}
        self._java_file_count = 0  # build_call_graph 累计
        # 黑名单: 这些包下的方法不导出 (对逆向无帮助)，遍历时直接剪掉目录树
        # 注意: 保留渗透常用库 (okhttp3/retrofit2 等) 不黑名单
        self._pkg_blacklist = (
            # ── Android / Dalvik / AndroidX
            'android.', 'androidx.', 'dalvik.', 'com.android.',
            # ── JDK 标准库
            'java.', 'javax.', 'sun.', 'com.sun.', 'jdk.',
            # ── 整根第三方命名空间 (优先剪枝，避免进入海量子目录)
            'org.', 'io.', 'antlr.',
            # ── Kotlin / KotlinX
            'kotlin.', 'kotlinx.',
            # ── XML / W3C / JSON 等基础
            'org.json.', 'org.xml.', 'org.w3c.', 'org.xmlpull.', 'org.jsoup.',
            # ── JUnit
            'junit.', 'org.junit.', 'org.hamcrest.',
            # ── Apache / Google 系库
            'org.apache.', 'com.google.',
            # ── JVM 框架 / 字节码 / 日志
            'org.springframework.', 'org.bouncycastle.', 'org.aspectj.', 'org.hibernate.',
            'org.jboss.', 'org.checkerframework.', 'org.codehaus.', 'org.quartz.',
            'org.slf4j.', 'org.dom4j.', 'org.antlr.', 'org.joda.', 'org.yaml.',
            'ch.qos.', 'net.bytebuddy.', 'net.logstash.',
            'javassist.', 'lombok.', 'jodd.', 'jline.',
            # ── 网络 / 序列化 / 数据库驱动
            'com.fasterxml.jackson.', 'io.netty.', 'org.redisson.', 'org.postgresql.',
            'com.mysql.', 'com.mchange.', 'com.rabbitmq.', 'com.thoughtworks.',
            'com.twelvemonkeys.', 'com.googlecode.', 'oracle.', 'redis.clients.',
            # ── 常见服务端依赖
            'com.netflix.', 'com.alibaba.', 'com.baomidou.', 'com.caucho.',
            'springfox.', 'freemarker.', 'reactor.', 'feign.', 'io.swagger.',
            # ── Square (okhttp/okio/retrofit 母公司内部代码, 但不黑名单 okhttp3/retrofit2 本身)
            'com.squareup.',
            # ── React / EventBus / GreenRobot
            'io.reactivex.', 'org.greenrobot.',
            # ── Glide / Picasso (图像库内部实现, 渗透看外层调用足够)
            'com.bumptech.',
            # ── Facebook / Bolts
            'com.facebook.', 'bolts.',
            # ── Sentry / Bugly / Crashlytics (上报 SDK 内部)
            'io.sentry.', 'com.tencent.bugly.', 'crashlytics.',
            # ── Flutter / Cordova 引擎
            'io.flutter.', 'io.flutter.plugins.', 'org.apache.cordova.',
            # ── ObjectBox / Realm (DB 驱动内部)
            'io.objectbox.', 'io.realm.',
            # ── Eclipse / Mozilla
            'org.eclipse.', 'org.mozilla.',
            # ── ASM / Bytecode 库
            'org.objectweb.asm.', 'org.ow2.asm.',
        )

        self._progress(0, '初始化')
        self._log(f'[+] 输出目录: {self.export_dir}')
        os.makedirs(self.native_dir, exist_ok=True)

    def _log(self, msg):
        if self.log_callback:
            self.log_callback(msg)
        else:
            print(msg)

    def _is_blacklisted_package(self, package):
        """判断包名是否位于黑名单前缀下，避免 android.foo 误匹配 androidfoo。"""
        normalized = package.strip('.')
        return bool(normalized) and f'{normalized}.'.startswith(self._pkg_blacklist)

    def _blacklist_root(self, package):
        """返回命中的最宽黑名单根，用于包名统计展示。"""
        normalized = package.strip('.')
        dotted = f'{normalized}.'
        matches = [prefix.rstrip('.') for prefix in self._pkg_blacklist if dotted.startswith(prefix)]
        return min(matches, key=len) if matches else None

    def _is_selected_package(self, package, include_ancestors=False):
        """判断包是否属于用户选择；遍历目录时可保留所选包的祖先目录。"""
        if self._selected_packages is None:
            return True
        normalized = package.strip('.')
        if not normalized:
            return include_ancestors or '(default)' in self._selected_packages
        for selected in self._selected_packages:
            if normalized == selected or normalized.startswith(f'{selected}.'):
                return True
            if include_ancestors and selected.startswith(f'{normalized}.'):
                return True
        return False

    def _source_root_package(self, root):
        rel_root = os.path.relpath(root, self.sources_dir)
        return '' if rel_root == '.' else '.'.join(Path(rel_root).parts)

    def _should_scan_source_root(self, root):
        package = self._source_root_package(root)
        return self._is_selected_package(package)

    def _prune_source_dirs(self, root, dirs):
        """原地剪枝黑名单及未选择的目录树，返回本次跳过数量。"""
        root_package = self._source_root_package(root)
        root_parts = tuple(root_package.split('.')) if root_package else ()
        kept_dirs = []
        skipped = 0
        for dirname in dirs:
            child_package = '.'.join((*root_parts, dirname))
            if (self._is_blacklisted_package(child_package)
                    or not self._is_selected_package(child_package, include_ancestors=True)):
                skipped += 1
            else:
                kept_dirs.append(dirname)
        dirs[:] = kept_dirs
        return skipped

    def discover_source_packages(self):
        """按两级根包统计源码文件，供扫描范围确认使用。"""
        available_counts = {}
        blacklisted_counts = {}
        if not os.path.exists(self.sources_dir):
            return [], []

        for root, _, files in os.walk(self.sources_dir):
            count = sum(1 for name in files if name.endswith(('.java', '.kt')))
            if not count:
                continue
            rel_root = os.path.relpath(root, self.sources_dir)
            parts = () if rel_root == '.' else Path(rel_root).parts
            full_package = '.'.join(parts) if parts else '(default)'
            blacklist_root = None if full_package == '(default)' else self._blacklist_root(full_package)
            if blacklist_root:
                blacklisted_counts[blacklist_root] = blacklisted_counts.get(blacklist_root, 0) + count
            else:
                package = '.'.join(parts[:2]) if parts else '(default)'
                available_counts[package] = available_counts.get(package, 0) + count

        order = lambda item: (-item[1], item[0])
        available = sorted(available_counts.items(), key=order)
        blacklisted = sorted(blacklisted_counts.items(), key=order)
        return available, blacklisted

    def select_source_packages(self):
        """列出并确认扫描包；无回调的 CLI 模式默认扫描全部非黑名单包。"""
        available, blacklisted = self.discover_source_packages()
        self._log(
            f'[*] 包名排查: 可扫描 {len(available)} 个根包, '
            f'黑名单跳过 {len(blacklisted)} 个根包'
        )
        for package, count in available:
            self._log(f'  [包] {package} ({count} 文件)')

        if self.package_select_callback:
            selected = self.package_select_callback(available, blacklisted)
            valid = {package for package, _ in available}
            self._selected_packages = frozenset(package for package in (selected or ()) if package in valid)
        else:
            self._selected_packages = None

        selected_count = len(available) if self._selected_packages is None else len(self._selected_packages)
        effective_packages = ([package for package, _ in available]
                              if self._selected_packages is None else sorted(self._selected_packages))
        self.report['findings']['selected_packages'] = effective_packages
        self._log(f'[+] 将扫描 {selected_count} 个根包，其他包不读取源码')

    def _progress(self, percent, status=''):
        if self.progress_callback:
            self.progress_callback(percent, status)

    def _confirm_packer_continue(self, hits):
        if not self.packer_confirm_callback:
            return True
        return bool(self.packer_confirm_callback(hits))

    # ── JADX 查找 ──────────────────────────

    def _ensure_exec(self, path):
        """Linux 下确保 jadx 可执行"""
        if not platform.system() == 'Windows':
            try:
                if not os.access(path, os.X_OK):
                    os.chmod(path, os.stat(path).st_mode | 0o111)
                    self._log(f'[*] 修复执行权限: {path}')
            except Exception:
                pass

    def _find_jadx(self, user_path=None):
        if user_path:
            up = Path(user_path)
            if up.exists():
                self._ensure_exec(str(up))
                return str(up)
            # Linux 下自动补 .bat 后缀尝试
            if platform.system() != 'Windows' and not user_path.endswith('.bat'):
                for alt in [up.parent / f'{up.name}.bat', up.parent / f'{up.name}.sh']:
                    if alt.exists():
                        self._ensure_exec(str(alt))
                        return str(alt)
        base_dir = Path(sys.argv[0]).parent if getattr(sys, 'frozen', False) else Path(__file__).parent
        is_win = platform.system() == 'Windows'
        jadx_name = 'jadx.bat' if is_win else 'jadx'

        # 脚本同级目录下搜索
        for c in [
            base_dir / 'bin' / jadx_name,
            base_dir / 'jadx' / 'bin' / jadx_name,
            base_dir / jadx_name,
        ]:
            if c.exists():
                self._ensure_exec(str(c))
                return str(c)

        # PATH 搜索
        for name in (['jadx.bat', 'jadx'] if is_win else ['jadx', 'jadx.bat']):
            found = shutil.which(name)
            if found:
                try:
                    subprocess.run([found, '--version'], capture_output=True, check=True)
                    return found
                except Exception:
                    continue
        return None

    # ── CFR (Java 专用反编译器) ──────────────

    def _find_java(self):
        """定位可用的 java 命令"""
        if getattr(self, '_java_cmd', None):
            return self._java_cmd
        for cand in (shutil.which('java'), os.environ.get('JAVA_HOME', '')):
            if cand:
                base = os.path.join(cand, 'bin', 'java')
                if cand == shutil.which('java') and os.path.isfile(cand):
                    base = cand
                elif os.path.isfile(base):
                    base = base
                else:
                    continue
                try:
                    subprocess.run([base, '-version'], capture_output=True, text=True, timeout=20)
                    self._java_cmd = base
                    return base
                except Exception:
                    continue
        # JAVA_HOME 单独再试一次
        jh = os.environ.get('JAVA_HOME')
        if jh:
            base = os.path.join(jh, 'bin', 'java')
            if os.path.isfile(base):
                try:
                    subprocess.run([base, '-version'], capture_output=True, text=True, timeout=20)
                    self._java_cmd = base
                    return base
                except Exception:
                    pass
        return None

    def _find_cfr(self, user_path=None):
        """定位 cfr.jar (bin/cfr.jar / lib/cfr.jar / 脚本同目录 / PATH)"""
        base_dir = Path(sys.argv[0]).parent if getattr(sys, 'frozen', False) else Path(__file__).parent
        if user_path:
            up = Path(user_path)
            if up.exists():
                return str(up)
        for cand in [base_dir / 'bin' / 'cfr.jar', base_dir / 'lib' / 'cfr.jar', base_dir / 'cfr.jar']:
            if cand.exists():
                return str(cand)
        found = shutil.which('cfr.jar')
        return found if found else None

    def run_cfr(self):
        """用 CFR 反编译纯 Java 字节码 (.jar / .class)，比 JADX 快且输出干净"""
        self._progress(5, '检查 CFR')
        if getattr(self, 'cfr_cmd', None):
            self._log(f'[*] CFR: {self.cfr_cmd}')
        else:
            self._log('[!] 未找到 cfr.jar (bin/cfr.jar)，改用 JADX')
            return False
        java_cmd = self._find_java()
        if not java_cmd:
            self._log('[!] 未找到 Java，CFR 无法运行，改用 JADX')
            return False
        if self.file_ext not in CFR_PREFERRED_EXTS:
            self._log(f'[*] 文件类型 {self.file_ext} 不适用 CFR，改用 JADX')
            return False

        try:
            os.makedirs(self.sources_dir, exist_ok=True)
        except OSError as e:
            self._log(f'[-] 无法创建源码目录: {e}')
            return False

        cmd = [java_cmd, '-jar', self.cfr_cmd,
               '--outputdir', self.sources_dir,
               '--silent', 'true',
               self.apk_path]
        self._log('[*] CFR 反编译中 ({})...'.format(os.path.basename(self.apk_path)))
        self._progress(10, 'CFR 反编译中')
        try:
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    text=True, encoding='utf-8', errors='replace',
                                    bufsize=1, creationflags=0)
        except FileNotFoundError as e:
            self._log(f'[-] CFR 启动失败: {e}，改用 JADX')
            return False
        except OSError as e:
            self._log(f'[-] CFR 启动失败: {e}，改用 JADX')
            return False

        # 流式读取，防止大 jar 缓存撑爆内存
        last_lines = []
        try:
            with proc.stdout:
                for line in proc.stdout:
                    line = line.strip()
                    if not line:
                        continue
                    last_lines.append(line)
                    if len(last_lines) > 30:
                        last_lines.pop(0)
            try:
                returncode = proc.wait(timeout=900)
            except subprocess.TimeoutExpired:
                try:
                    proc.kill()
                except Exception:
                    pass
                self._log('[-] CFR 反编译超时 (15 分钟)，改用 JADX')
                return False
        except Exception as e:
            self._log(f'[-] CFR 运行异常: {e}')
            return False

        # 清理 CFR 的 summary.txt 附加文件
        summary = os.path.join(self.sources_dir, 'summary.txt')
        if os.path.exists(summary):
            try:
                os.remove(summary)
            except Exception:
                pass

        # 检查产出
        java_count = 0
        if os.path.isdir(self.sources_dir):
            for _, _, fs in os.walk(self.sources_dir):
                java_count += sum(1 for f in fs if f.endswith('.java'))
        if returncode != 0 or java_count == 0:
            self._log(f'[-] CFR 未产出 Java 源码 (rc={returncode})，改用 JADX')
            if last_lines:
                self._log('  CFR 输出: ' + last_lines[-1])
            return False
        self._log(f'[+] CFR 生成 {java_count} 个 Java 源文件')
        self._progress(40, f'反编译完成 ({java_count} 文件)')
        return True

    def run_decompiler(self):
        """反编译调度: JAR/CLASS 优先 CFR (快)，失败回退 JADX；其余类型走 JADX"""
        if self.decompiler == 'cfr' or (self.decompiler == 'auto' and self.file_ext in CFR_PREFERRED_EXTS):
            ok = self.run_cfr()
            if ok:
                return True
            self._log('[*] CFR 失败，回退 JADX 反编译...')
            return self.run_jadx()
        # auto 非 jar/class 或显式 jadx → 直接用 JADX
        return self.run_jadx()

    # ── JADX 反编译 ────────────────────────

    def run_jadx(self):
        """运行 JADX 反编译 APK"""
        self._progress(5, '检查 JADX')
        if not self.jadx_cmd:
            self._log('[!] 未找到 JADX，请使用 --jadx 指定路径')
            return False

        self._log(f'[*] JADX: {self.jadx_cmd}')

        # Check Java
        try:
            subprocess.run(['java', '-version'], capture_output=True, text=True)
        except FileNotFoundError:
            self._log('[!] 未找到 Java，请安装 JDK 11+')
            return False

        # Build command
        # 注: 去掉 --deobf 和 --show-bad-code (默认 JADX CLI 不开这两个，
        #   --deobf 启用 deobfuscator 重命名混淆名 → 大型 APK 拖慢 2-3x，
        #   --show-bad-code 即使反编译失败也输出代码 → 拖慢且代码质量差)
        # 加 --no-replace-consts 跳过常量替换加速；threads 自适应 CPU 核数
        try:
            cpu_count = os.cpu_count() or 4
        except Exception:
            cpu_count = 4
        threads_count = max(min(cpu_count, 8), 2)
        cmd = [
            self.jadx_cmd,
            '-d', self.export_dir,
            '--no-replace-consts',
            '--threads-count', str(threads_count),
        ]
        # 非 APK 类文件 (jar/class/dar等) 无需解码资源，加 --no-res 提速
        if not self.is_apk_like:
            cmd.append('--no-res')
        cmd.append(self.apk_path)
        use_shell = platform.system() == 'Windows' and self.jadx_cmd.endswith('.bat')
        if use_shell:
            cmd = ['cmd', '/c'] + cmd

        self._log('[*] 开始反编译 (约 1-5 分钟)...')
        self._progress(10, '反编译中')

        # 流式读取 stdout: 仅保留关键行，不缓存全部输出
        has_jadx_errors = False
        total = 0
        # 限制 JADX JVM 堆上限，避免大 APK 反编译时 JVM 自身吃满物理内存
        # jadx.bat 会读 JAVA_OPTS 并拼到 java 命令行；-Xmx 是硬上限，会覆盖 MaxRAMPercentage
        total_ram = 0
        try:
            total_ram = os.sysconf('SC_PAGE_COUNT') * os.sysconf('SC_PAGE_SIZE')
        except (ValueError, OSError, AttributeError):
            total_ram = 0
        if not total_ram and sys.platform.startswith('win'):
            try:
                import ctypes
                class MEMORYSTATUSEX(ctypes.Structure):
                    _fields_ = [('dwLength', ctypes.c_ulong), ('dwMemoryLoad', ctypes.c_ulong),
                                ('ullTotalPhys', ctypes.c_ulonglong), ('ullAvailPhys', ctypes.c_ulonglong),
                                ('ullTotalPageFile', ctypes.c_ulonglong), ('ullAvailPageFile', ctypes.c_ulonglong),
                                ('ullTotalVirtual', ctypes.c_ulonglong), ('ullAvailVirtual', ctypes.c_ulonglong),
                                ('ullAvailExtendedVirtual', ctypes.c_ulonglong)]
                m = MEMORYSTATUSEX()
                m.dwLength = ctypes.sizeof(m)
                ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m))
                total_ram = m.ullTotalPhys
            except Exception:
                total_ram = 0
        # 目标: JVM 堆最多用物理内存的 50% 或 4GB 取小者，留一半给 Python/系统
        jadx_env = None
        if total_ram:
            xmx_bytes = min(total_ram // 2, 4 * 1024 * 1024 * 1024)
            xmx_mb = max(xmx_bytes // (1024 * 1024), 1024)
            jadx_env = os.environ.copy()
            jadx_env['JAVA_OPTS'] = f'-Xmx{xmx_mb}M -Xms512M'
        try:
            proc = subprocess.Popen(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, encoding='utf-8', errors='replace', bufsize=1,
                env=jadx_env,
            )
            try:
                for line in proc.stdout:
                    line = line.rstrip('\n')
                    if not line:
                        continue
                    low = line.lower()
                    if 'finished with errors' in low:
                        has_jadx_errors = True
                        continue
                    if 'progress' in low or 'ERROR' in line:
                        self._log(f'  {line.strip()}')
                    m = re.search(r'(\d+)\s+of\s+(\d+)', line)
                    if m:
                        total = int(m.group(2))
            finally:
                proc.stdout.close()
                rc = proc.wait(timeout=600)
        except subprocess.TimeoutExpired:
            try:
                proc.kill()
            except Exception:
                pass
            self._log('[-] 反编译超时 (10分钟)')
            return False
        except FileNotFoundError as e:
            self._log(f'[-] JADX 启动失败: {e}')
            return False

        # JADX 不会输出 100%，补一条
        if total:
            self._log(f'  INFO  - progress: {total} of {total} (100%)')

        self._progress(40, '反编译完成，检查结果')

        if os.path.exists(self.sources_dir):
            file_count = sum(len(files) for _, _, files in os.walk(self.sources_dir))
            self._log(f'[+] 生成 {file_count} 个 Java/Kotlin 源文件')
        else:
            self._log('[-] 未生成源码目录，检查 jadx 输出')
            # Try to find sources elsewhere
            if os.path.exists(self.export_dir):
                contents = os.listdir(self.export_dir)
                self._log(f'  export_dir 内容: {contents[:10]}')
            return False

        # Also collect lib directory
        if os.path.exists(os.path.join(self.export_dir, 'lib')):
            self.lib_dir = os.path.join(self.export_dir, 'lib')
            self._log(f'[+] 发现 lib 目录: {self.lib_dir}')

        if has_jadx_errors:
            self._log('[i] JADX "finished with errors" 属于正常情况 — '
                      '部分框架/依赖类无法反编译，不影响分析结果')

        return True

    def _extract_libs_from_apk(self):
        """从 APK/JAR (zip) 提取 lib/ 作为 JADX fallback"""
        if not self.is_apk_like:
            return
        if os.path.exists(self.lib_dir) and any(f.endswith('.so') for _, _, fs in os.walk(self.lib_dir) for f in fs):
            return  # JADX 已经提取
        self._log('[*] 尝试从 APK 直接提取 lib/ 目录...')
        try:
            with zipfile.ZipFile(self.apk_path) as zf:
                lib_entries = [n for n in zf.namelist() if n.startswith('lib/') and not n.endswith('/')]
                if not lib_entries:
                    return
                os.makedirs(self.lib_dir, exist_ok=True)
                for entry in lib_entries:
                    zf.extract(entry, self.export_dir)
                so_count = sum(1 for e in lib_entries if e.endswith('.so'))
                self._log(f'[+] 从 APK 提取 {so_count} 个 .so 文件到 {self.lib_dir}')
                self.lib_dir = os.path.join(self.export_dir, 'lib')
        except Exception as e:
            self._log(f'[-] lib 提取失败: {e}')

    # ── Smali 导出 (apktool) ─

    def run_smali(self):
        """用 apktool 导出 smali，必要时先重新打包 APK 修复 zip 结构"""
        self._log('[*] 导出 Smali (apktool)...')
        self._progress(42, '导出 Smali')

        # 先检查 APK 内是否有 DEX
        dex_files = []
        try:
            with zipfile.ZipFile(self.apk_path) as zf:
                dex_files = [n for n in zf.namelist() if n.endswith('.dex')]
        except Exception:
            pass
        if not dex_files:
            self._log('[!] APK 内无 DEX 文件，无法导出 smali')
            return False

        # 查找 apktool
        apktool_jar = os.path.join(Path(__file__).parent, 'lib', 'apktool.jar')
        apktool_bat = shutil.which('apktool') or shutil.which('apktool.bat')
        if os.path.exists(apktool_jar):
            apktool_cmd = ['java', '-jar', apktool_jar]
        elif apktool_bat:
            apktool_cmd = [apktool_bat]
        else:
            self._log('[!] apktool 未找到 (lib/apktool.jar 或 PATH)，跳过 smali')
            return False

        smali_dir = os.path.join(self.export_dir, 'smali')
        apk_abs = os.path.abspath(self.apk_path)

        def _run_apktool(target_path, timeout=300):
            """流式跑 apktool，仅保留尾部少量 stderr 行，不缓存全部输出"""
            from collections import deque
            last_lines = deque(maxlen=8)
            try:
                proc = subprocess.Popen(
                    apktool_cmd + ['d', '-f', '-o', smali_dir, target_path],
                    stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                    text=True, encoding='utf-8', errors='replace',
                )
            except FileNotFoundError as e:
                return -1, f'apktool 启动失败: {e}'
            try:
                for line in proc.stderr:
                    last_lines.append(line.rstrip('\n'))
                rc = proc.wait(timeout=timeout)
                return rc, '\n'.join(last_lines)
            except subprocess.TimeoutExpired:
                try:
                    proc.kill()
                except Exception:
                    pass
                return -1, 'Smali 超时'
            finally:
                if proc.stderr:
                    proc.stderr.close()

        # 尝试原始路径直接跑
        last_err = ''
        for attempt_path in [apk_abs, os.path.normpath(self.apk_path), str(Path(self.apk_path).resolve())]:
            rc, last_err = _run_apktool(attempt_path)
            if rc == 0:
                smali_files = sum(1 for _, _, fs in os.walk(smali_dir) for f in fs if f.endswith('.smali'))
                if smali_files:
                    self._log(f'[+] Smali 完成: {smali_files} 个文件')
                    return True

        if last_err:
            self._log(f'  [-] apktool 错误: {last_err.split(chr(10))[0]}')

        # 原始路径都失败 → 用 Python 重新打包 APK (修复 zip 结构问题)
        self._log('[*] 原始 APK 路径失败，尝试重新打包修复 zip 结构...')
        import tempfile
        try:
            with tempfile.NamedTemporaryFile(suffix='.apk', delete=False) as tmp:
                repacked_path = tmp.name
            with zipfile.ZipFile(self.apk_path, 'r') as zin:
                with zipfile.ZipFile(repacked_path, 'w', zipfile.ZIP_DEFLATED) as zout:
                    for item in zin.infolist():
                        data = zin.read(item.filename)
                        zout.writestr(item, data)
            self._log(f'  [*] 重新打包: {repacked_path}')
            rc, last_err = _run_apktool(repacked_path)
            if rc != 0:
                self._log(f'  [-] apktool 重打包后仍失败:')
                for line in last_err.splitlines()[:8]:
                    self._log(f'    {line.strip()}')
            try:
                os.unlink(repacked_path)
            except Exception:
                pass
            if rc == 0:
                smali_files = sum(1 for _, _, fs in os.walk(smali_dir) for f in fs if f.endswith('.smali'))
                if smali_files:
                    self._log(f'[+] Smali 完成 (重新打包): {smali_files} 个文件')
                    return True
        except Exception as e:
            self._log(f'  [-] 重新打包异常: {e}')

        self._log(f'[-] Smali 失败')
        return False

    # ── Manifest 分析 ──────────────────────

    def _extract_basic_metadata(self):
        """提取包名和版本 (始终执行，不依赖 enable_scan)"""
        # 1) APK 类文件尝试解析 Manifest
        if self.is_apk_like:
            for mp in [os.path.join(self.resources_dir, 'AndroidManifest.xml'),
                       os.path.join(self.export_dir, 'AndroidManifest.xml')]:
                if not os.path.exists(mp):
                    continue
                try:
                    tree = ET.parse(mp)
                    root = tree.getroot()
                    ns = '{http://schemas.android.com/apk/res/android}'
                    pkg = root.attrib.get('package', '') or ''
                    ver = root.attrib.get(f'{ns}versionName', '') or ''
                    if pkg:
                        self.report['findings']['package'] = pkg
                    if ver:
                        self.report['findings']['version'] = ver
                    return
                except Exception:
                    # 二进制 XML fallback: 提取字符串
                    try:
                        raw = open(mp, 'rb').read()
                        texts = re.findall(rb'[\x20-\x7e]{4,}', raw)
                        decoded = [t.decode('ascii', errors='ignore') for t in texts]
                        for t in decoded:
                            if re.match(r'^[a-z][a-z0-9]*(\.[a-z][a-z0-9]*)+$', t):
                                self.report['findings']['package'] = t
                                break
                        for t in decoded:
                            if re.match(r'^\d+\.\d+(\.\d+)?$', t) and len(t) < 10:
                                self.report['findings']['version'] = t
                                break
                        return
                    except Exception:
                        continue

        # 2) Manifest 全失败或非 APK → 从 sources 目录结构推断包名
        if not self.report['findings'].get('package') and os.path.exists(self.sources_dir):
            # 取 sources 下最深的公共前缀目录作为包名
            pkg_candidates = {}
            for root, dirs, files in os.walk(self.sources_dir):
                for f in files:
                    if not f.endswith('.java'):
                        continue
                    rel = os.path.relpath(root, self.sources_dir)
                    if rel == '.':
                        continue
                    pkg = rel.replace(os.sep, '.')
                    pkg_candidates[pkg] = pkg_candidates.get(pkg, 0) + 1
            if pkg_candidates:
                # 排除 android/kotlin/java 等系统包
                filtered = {p: c for p, c in pkg_candidates.items()
                            if not self._is_blacklisted_package(p)}
                if filtered:
                    best = max(filtered, key=filtered.get)
                    self.report['findings']['package'] = best
                    self._log(f'  [+] 从 sources 结构推断包名: {best}')

    def analyze_manifest(self):
        """解析 AndroidManifest.xml，提取权限、组件、DeepLink"""
        self._log('[*] 分析 AndroidManifest.xml...')
        self._progress(45, '分析 Manifest')

        # Try resources dir first, then export root
        manifest_path = os.path.join(self.resources_dir, 'AndroidManifest.xml')
        if not os.path.exists(manifest_path):
            manifest_path = os.path.join(self.export_dir, 'AndroidManifest.xml')
        if not os.path.exists(manifest_path):
            self._log('[-] 未找到 AndroidManifest.xml')
            return

        try:
            tree = ET.parse(manifest_path)
            root = tree.getroot()
            ns = '{http://schemas.android.com/apk/res/android}'

            package = root.attrib.get('package', '未知')
            version = root.attrib.get(f'{ns}versionName', '未知')
            self.report['findings']['package'] = package
            self.report['findings']['version'] = version
            self._log(f'[+] 包名: {package}, 版本: {version}')

            # Permissions
            dangerous_perms = [
                'READ_SMS', 'RECEIVE_SMS', 'SEND_SMS', 'READ_CONTACTS',
                'RECORD_AUDIO', 'CAMERA', 'ACCESS_FINE_LOCATION',
                'SYSTEM_ALERT_WINDOW', 'REQUEST_INSTALL_PACKAGES',
                'QUERY_ALL_PACKAGES', 'WRITE_EXTERNAL_STORAGE',
                'READ_PHONE_STATE', 'ACCESS_COARSE_LOCATION', 'READ_CALL_LOG',
                'PROCESS_OUTGOING_CALLS', 'BIND_ACCESSIBILITY_SERVICE',
            ]
            all_perms = []
            found_dangerous = []
            for perm in root.iter('uses-permission'):
                name = perm.attrib.get(f'{ns}name', '')
                if name:
                    all_perms.append(name)
                    if any(d in name for d in dangerous_perms):
                        found_dangerous.append(name)
                        self.report['high_risks'].append(f'危险权限: {name}')

            self.report['findings']['permissions'] = all_perms
            self.report['findings']['dangerous_permissions'] = found_dangerous
            if found_dangerous:
                self._log(f'  🔴 发现 {len(found_dangerous)} 个危险权限')
            else:
                self._log('  🟢 未发现危险权限')

            # Exported components
            app = root.find('application')
            if app is not None:
                deep_links = []
                for comp_type in ['activity', 'service', 'receiver', 'provider']:
                    for comp in app.iter(comp_type):
                        cname = comp.attrib.get(f'{ns}name', 'unknown')
                        exported = comp.attrib.get(f'{ns}exported', 'false').lower() == 'true'
                        if exported:
                            self.report['high_risks'].append(f'导出{comp_type}: {cname}')
                        for i_f in comp.findall('intent-filter'):
                            for data in i_f.findall('data'):
                                scheme = data.attrib.get(f'{ns}scheme')
                                host = data.attrib.get(f'{ns}host')
                                if scheme:
                                    dl = f'{scheme}://{host}' if host else f'{scheme}://'
                                    deep_links.append(f'{cname}: {dl}')
                if deep_links:
                    self.report['findings']['deep_links'] = deep_links

            self._log('[+] Manifest 分析完成')
        except Exception as e:
            self._log(f'[-] Manifest XML 解析失败: {e}')
            # 二进制 AXML fallback: 提取可读字符串
            try:
                with open(manifest_path, 'rb') as f:
                    raw = f.read()
                self._log(f'  ㏈ 文件大小: {len(raw)} bytes，尝试提取字符串...')
                texts = re.findall(rb'[\x20-\x7e]{4,}', raw)
                decoded = [t.decode('ascii', errors='ignore') for t in texts]
                # 提取包名
                for t in decoded:
                    if re.match(r'^[a-z][a-z0-9]*(\.[a-z][a-z0-9]*)+$', t):
                        self.report['findings']['package'] = t
                        self._log(f'  [+] 从二进制提取包名: {t}')
                        break
                # 提取权限
                danger_names = ['READ_SMS','RECEIVE_SMS','CAMERA','RECORD_AUDIO',
                    'ACCESS_FINE_LOCATION','SYSTEM_ALERT_WINDOW','REQUEST_INSTALL_PACKAGES',
                    'WRITE_EXTERNAL_STORAGE','READ_PHONE_STATE','BIND_ACCESSIBILITY_SERVICE']
                found_dp = []
                for t in decoded:
                    if any(d in t for d in danger_names):
                        found_dp.append(t)
                        self.report['high_risks'].append(f'危险权限: {t}')
                if found_dp:
                    self.report['findings']['dangerous_permissions'] = found_dp
                # 提取 version
                for t in decoded:
                    if re.match(r'^\d+\.\d+(\.\d+)?$', t) and len(t) < 10:
                        self.report['findings']['version'] = t
                        break
            except Exception as e2:
                self._log(f'  [-] 二进制 fallback 也失败: {e2}')

    # ── 源码搜索 ───────────────────────────

    def search_sources(self, pattern, file_exts=('.java', '.kt', '.xml'), max_size=10*1024*1024):
        """在反编译源码中流式正则搜索 (不缓存，逐行扫描后立即释放)"""
        matches = []
        search_dir = self.sources_dir
        if not os.path.exists(search_dir):
            return matches

        if isinstance(pattern, str):
            pattern = re.compile(pattern, re.IGNORECASE)

        for root, dirs, files in os.walk(search_dir):
            self._prune_source_dirs(root, dirs)
            if not self._should_scan_source_root(root):
                continue
            for f in files:
                if not f.endswith(file_exts):
                    continue
                fpath = os.path.join(root, f)
                try:
                    if os.path.getsize(fpath) > max_size:
                        continue
                except OSError:
                    continue
                try:
                    with open(fpath, 'r', encoding='utf-8', errors='ignore') as fh:
                        for lineno, line in enumerate(fh, 1):
                            if pattern.search(line):
                                matches.append(f'{fpath}:{lineno}: {line.strip()}')
                except Exception:
                    continue
        return matches

    def search_sources_multi(self, patterns, file_exts=('.java', '.kt', '.xml'), max_size=10*1024*1024):
        """一次源码遍历同时执行多组正则，返回 key -> 匹配行列表。"""
        keys = list(patterns)
        compiled = {}
        alternatives = []
        for key in keys:
            pattern = patterns[key]
            source = pattern if isinstance(pattern, str) else pattern.pattern
            source = re.sub(r'^\(\?i\)', '', source)
            compiled[key] = re.compile(source, re.IGNORECASE)
            alternatives.append(f'(?:{source})')
        combined = re.compile('|'.join(alternatives), re.IGNORECASE)
        matches = {key: [] for key in keys}
        for fpath, lineno, line in self._iter_source_lines(file_exts, max_size):
            if combined.search(line):
                rendered = f'{fpath}:{lineno}: {line.strip()}'
                for key, pattern in compiled.items():
                    if pattern.search(line):
                        matches[key].append(rendered)
        return matches

    def _iter_source_lines(self, file_exts=('.java', '.kt', '.xml'), max_size=10*1024*1024):
        """流式遍历源码行 (生成器，绝不缓存) — yield (fpath, lineno, line)"""
        search_dir = self.sources_dir
        if not os.path.exists(search_dir):
            return
        for root, dirs, files in os.walk(search_dir):
            self._prune_source_dirs(root, dirs)
            if not self._should_scan_source_root(root):
                continue
            for f in files:
                if not f.endswith(file_exts):
                    continue
                fpath = os.path.join(root, f)
                try:
                    if os.path.getsize(fpath) > max_size:
                        continue
                except OSError:
                    continue
                try:
                    with open(fpath, 'r', encoding='utf-8', errors='ignore') as fh:
                        for lineno, line in enumerate(fh, 1):
                            yield fpath, lineno, line
                except Exception:
                    continue

    # ── URL 提取 ───────────────────────────

    def extract_urls(self):
        """深度提取 URL、IP、Base64 编码的 URL"""
        self._log('[*] 提取 URL / IP...')
        self._progress(55, '提取 URL')
        protocol = r'(?:https?|ftp|rtsp|mms|wss?)'
        ip = r'\d{1,3}(?:\.\d{1,3}){3}'
        host = r'(?:(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}|' + ip + r')'
        port = r'(?::\d{1,5})?'
        path = r'(?:/[^\s"\'<>]*)?'
        url_pattern = rf'(?i)\b({protocol}://{host}{port}{path})'

        urls = set()
        url_re = re.compile(url_pattern)
        b64_re = re.compile(r'([A-Za-z0-9+/]{40,}={0,2})', re.IGNORECASE)
        for _fpath, _lineno, line in self._iter_source_lines():
            urls.update(match.group(1) for match in url_re.finditer(line))
            for match in b64_re.finditer(line):
                try:
                    candidate = match.group(1)
                    if len(candidate) % 4 == 0:
                        decoded = base64.b64decode(candidate, validate=False).decode('utf-8', errors='ignore')
                        if re.search(r'https?://', decoded):
                            urls.add(f'[BASE64] {decoded.strip()}')
                except Exception:
                    pass

        # Scan manifest
        for manifest_candidate in [
            os.path.join(self.resources_dir, 'AndroidManifest.xml'),
            os.path.join(self.export_dir, 'AndroidManifest.xml'),
        ]:
            if os.path.exists(manifest_candidate):
                with open(manifest_candidate, 'r', encoding='utf-8', errors='ignore') as f:
                    urls.update(re.findall(url_pattern, f.read()))

        self.report['findings']['urls'] = sorted(urls)
        self._log(f'[+] 提取到 {len(urls)} 个 URL/IP')

    # ── SDK 检测 ───────────────────────────

    def detect_sdk(self):
        """检测第三方 SDK / 框架 (批量正则一次过)"""
        self._log('[*] 检测 SDK / 框架...')
        self._progress(60, '检测 SDK')
        sdks = {
            '广告':     ['admob', 'unityads', 'vungle', 'chartboost', 'mopub'],
            '跟踪':     ['appsflyer', 'adjust', 'firebase', 'umeng', 'googleanalytics'],
            '热更新':   ['tinker', 'robust', 'hotfix', 'sophix'],
            '加固':     ['secneo', 'ijiami', 'bangcle', 'baiduprotect', 'qihoo', 'tencentlegu'],
            'Hook检测': ['frida', 'xposed', 'substrate', 'magisk'],
            '支付':     ['alipay', 'wechatpay', 'unionpay'],
            '社交':     ['weibo', 'qq', 'wechat'],
            '地图':     ['amap', 'baidumap', 'googlemap'],
            '推送':     ['jpush', 'getui', 'xiaomipush', 'huaweipush'],
        }
        # 一次性编译所有 SDK 关键字正则
        all_kw = {kw: cat for cat, kws in sdks.items() for kw in kws}
        found = {}
        # 流式扫描: 逐行匹配，不缓存任何源码
        for fpath, _lineno, line in self._iter_source_lines(('.java', '.kt')):
            lower_line = line.lower()
            for kw, category in all_kw.items():
                if kw in lower_line:
                    found.setdefault(category, set()).add(kw)
        for cat, vals in found.items():
            self.report['medium_risks'].append(f'检测到 {cat} SDK: {", ".join(sorted(vals))}')
        self.report['findings']['sdk'] = {k: list(v) for k, v in found.items()}
        if found:
            total = sum(len(v) for v in found.values())
            self._log(f'[+] 检测到 {total} 个 SDK ({len(found)} 类)')

    # ── 危险 API 检测 ──────────────────────

    def dangerous_apis(self):
        """扫描高危 API 调用"""
        self._log('[*] 扫描危险 API...')
        self._progress(65, '扫描危险 API')
        apis = {
            'WebView RCE (addJavascriptInterface)': r'addJavascriptInterface\s*\(',
            'WebView JS 启用 (XSS 风险)':           r'setJavaScriptEnabled\s*\(\s*true',
            '命令执行 (Runtime.exec)':               r'Runtime\.getRuntime\(\)\.exec\(',
            '动态加载 DEX (DexClassLoader)':         r'DexClassLoader\(',
            '反射加载 (Class.forName)':              r'Class\.forName\s*\(',
            '文件操作 (File I/O)':                   r'openFileOutput|openFileInput|FileInputStream',
            '原始 SQL 查询':                         r'rawQuery\s*\(|execSQL\s*\(',
            '外部存储使用':                          r'getExternalStorageDirectory|getExternalFilesDir',
            'SSL 绕过':                             r'onReceivedSslError.*proceed',
            '空 TrustManager':                      r'checkServerTrusted',
        }
        matches_by_api = self.search_sources_multi(apis)
        for name, matches in matches_by_api.items():
            if matches:
                self.report['high_risks'].append(f'{name} ({len(matches)} 处)')
                self.report['findings'].setdefault('dangerous_apis', {})[name] = matches[:5]

        apis_found = self.report['findings'].get('dangerous_apis', {})
        if apis_found:
            self._log(f'  🔴 发现 {len(apis_found)} 类危险 API')

    # ── 加固检测 ───────────────────────────

    def detect_packer(self):
        """Detect APK packers/protectors using ApkCheckPack-style signatures."""
        self._log('[*] Detecting APK packers...')
        self._progress(50, 'Detect packer')

        try:
            with zipfile.ZipFile(self.apk_path) as zf:
                # 单遍扫: entry_set 用于 sopath 精确查，dex_names 单独留
                # 不再保留 entries list，迭代时直接用 infolist()
                entry_set = set()
                dex_names = []
                for info in zf.infolist():
                    name = info.filename.replace('\\', '/')
                    entry_set.add(name)
                    if name.endswith('.dex'):
                        dex_names.append(info.filename)
        except Exception as e:
            self._log(f'  [-] Packer scan failed: {e}')
            self.report['findings']['packer'] = []
            return

        matches = []
        compiled = {}
        jclass_rules = []
        # 预收集所有 soname/other/regex 签名，避免对 entry_set 多次外层迭代
        all_soname = []   # (vendor, sig_lower, sig)
        all_other = []    # (vendor, sig_lower, sig)
        all_regex = []    # (vendor, compiled_re, pattern)
        for vendor, rule in PACKER_RULES.items():
            for sig in rule.get('sopath', []):
                if sig in entry_set:
                    matches.append({'vendor': vendor, 'type': 'sopath', 'signature': sig, 'file': sig})
            for sig in rule.get('soname', []):
                all_soname.append((vendor, sig.lower(), sig))
            for sig in rule.get('other', []):
                all_other.append((vendor, sig.lower(), sig))
            for pattern in rule.get('soregex', []):
                try:
                    cre = compiled.setdefault(pattern, re.compile(pattern, re.I))
                    all_regex.append((vendor, cre, pattern))
                except re.error:
                    continue
            for sig in rule.get('jclass', []):
                sig_bytes = sig.encode('utf-8', errors='ignore') if sig else b''
                if sig_bytes:
                    jclass_rules.append((vendor, sig, sig_bytes))

        # 单遍遍历所有 entry，匹配 soname/other/regex (避免 entries list + entry_set 双份)
        for entry in entry_set:
            base_lower = os.path.basename(entry).lower()
            entry_lower = entry.lower()
            for vendor, sig_lower, sig in all_soname:
                if sig_lower in base_lower:
                    matches.append({'vendor': vendor, 'type': 'soname', 'signature': sig, 'file': entry})
            for vendor, sig_lower, sig in all_other:
                if sig_lower in entry_lower:
                    matches.append({'vendor': vendor, 'type': 'asset', 'signature': sig, 'file': entry})
            for vendor, cre, pattern in all_regex:
                if cre.search(entry):
                    matches.append({'vendor': vendor, 'type': 'regex', 'signature': pattern, 'file': entry})

        if jclass_rules and dex_names:
            try:
                with zipfile.ZipFile(self.apk_path) as zf:
                    for dex_name in dex_names:
                        try:
                            with zf.open(dex_name) as fh:
                                tail = b''
                                hit_rules = set()
                                while True:
                                    chunk = fh.read(1024 * 1024)
                                    if not chunk:
                                        break
                                    buf = tail + chunk
                                    for idx, (vendor, sig, sig_bytes) in enumerate(jclass_rules):
                                        if idx not in hit_rules and sig_bytes in buf:
                                            matches.append({'vendor': vendor, 'type': 'jclass', 'signature': sig, 'file': dex_name})
                                            hit_rules.add(idx)
                                    tail = buf[-256:]
                        except Exception:
                            continue
            except Exception:
                pass

        unique = []
        seen = set()
        for item in matches:
            key = (item['vendor'], item['type'], item['signature'], item['file'])
            if key in seen:
                continue
            seen.add(key)
            unique.append(item)

        self.report['findings']['packer'] = unique
        if unique:
            vendors = sorted({m['vendor'] for m in unique})
            self.report['high_risks'].append(f'Detected APK packer/protector: {", ".join(vendors)}')
            self._log(f'  [!] Packer detected: {", ".join(vendors)} ({len(unique)} hits)')
            if not self._confirm_packer_continue(unique):
                self._log('  [-] Analysis stopped by user after packer detection')
                raise AnalysisStopped('Analysis stopped by user after packer detection')
        else:
            self.report['low_risks'].append('No known APK packer detected')
            self._log('  [+] No known APK packer detected')

    # ── SO 调用链分析 ──────────────────────

    @staticmethod
    def _native_arch_from_path(so_path):
        parts = [p.lower() for p in Path(so_path).parts]
        name = os.path.basename(so_path).lower()
        text = '/'.join(parts)
        if 'x86_64' in parts or 'x86_64' in name:
            return 'x86_64'
        if 'x86' in parts or name.startswith('x86') or '/x86/' in text:
            return 'x86'
        if 'arm64-v8a' in parts or 'arm64' in name or 'aarch64' in name:
            return 'arm64-v8a'
        if 'armeabi-v7a' in parts or 'armeabi' in parts or 'arm' in name:
            return 'armeabi-v7a'
        return 'unknown'

    @staticmethod
    def _native_arch_rank(arch):
        priority = {
            'x86_64': 0,
            'x86': 1,
            'arm64-v8a': 2,
            'arm64': 2,
            'armeabi-v7a': 3,
            'arm': 3,
            'unknown': 9,
        }
        return priority.get(arch, 8)

    def _select_native_so_files(self, so_files):
        selected = {}
        for so_path in so_files:
            name = os.path.basename(so_path)
            arch = self._native_arch_from_path(so_path)
            rank = self._native_arch_rank(arch)
            current = selected.get(name)
            if current is None or rank < current[0]:
                selected[name] = (rank, arch, so_path)
        return [item[2] for item in sorted(selected.values(), key=lambda x: (x[0], os.path.basename(x[2]).lower()))]

    @staticmethod
    def _find_objdump():
        for tool in ('llvm-objdump', 'objdump'):
            path = shutil.which(tool)
            if path:
                return path
        return None

    @staticmethod
    def _is_native_call_mnemonic(mnemonic):
        m = mnemonic.lower()
        return m in ('call', 'callq', 'bl', 'blr', 'jal', 'jalr') or m.startswith('call')

    @staticmethod
    def _is_native_jump_mnemonic(mnemonic):
        m = mnemonic.lower()
        return (m.startswith('j') or m in (
            'b', 'b.eq', 'b.ne', 'b.gt', 'b.ge', 'b.lt', 'b.le',
            'cbz', 'cbnz', 'tbz', 'tbnz', 'beq', 'bne',
        ))

    def _disassemble_jni_function(self, so_path, fn_name):
        try:
            if os.path.getsize(so_path) > 30 * 1024 * 1024:
                return {'available': False, 'reason': 'so-too-large-for-cfg', 'instructions': [], 'calls': [], 'branches': []}
        except OSError:
            pass
        objdump = self._find_objdump()
        if not objdump:
            return {'available': False, 'reason': 'objdump-not-found', 'instructions': [], 'calls': [], 'branches': []}
        commands = [
            [objdump, '-d', '--demangle', f'--disassemble={fn_name}', so_path],
            [objdump, '-d', f'--disassemble={fn_name}', so_path],
        ]
        text = ''
        for cmd in commands:
            try:
                r = subprocess.run(cmd, capture_output=True, text=True, timeout=10, errors='replace')
            except Exception:
                continue
            if r.returncode == 0 and fn_name in r.stdout:
                if len(r.stdout) > 2 * 1024 * 1024:
                    return {'available': False, 'reason': 'disassembly-too-large', 'instructions': [], 'calls': [], 'branches': []}
                text = r.stdout
                break
        if not text:
            return {'available': False, 'reason': 'symbol-disassembly-unavailable', 'instructions': [], 'calls': [], 'branches': []}
        return self._parse_objdump_function(text, fn_name)

    @staticmethod
    def _parse_objdump_function(text, fn_name):
        in_fn = False
        instructions = []
        calls = []
        branches = []
        label_re = re.compile(r'^\s*([0-9a-fA-F]+)\s+<([^>]+)>:')
        ins_re = re.compile(r'^\s*([0-9a-fA-F]+):\s+(?:[0-9a-fA-F]{2,}\s+)*\s*([A-Za-z.][\w.]*)\s*(.*)$')
        for line in text.splitlines():
            label = label_re.match(line)
            if label:
                sym = label.group(2)
                if in_fn and sym != fn_name:
                    break
                in_fn = sym == fn_name
                continue
            if not in_fn:
                continue
            m = ins_re.match(line)
            if not m:
                continue
            addr, mnemonic, operands = m.group(1), m.group(2), m.group(3).strip()
            item = {'addr': addr, 'op': mnemonic, 'args': operands}
            instructions.append(item)
            target_match = re.search(r'<([^>]+)>', operands)
            target = target_match.group(1) if target_match else operands
            if APKAnalyzer._is_native_call_mnemonic(mnemonic):
                calls.append({'addr': addr, 'target': target})
            elif APKAnalyzer._is_native_jump_mnemonic(mnemonic):
                branches.append({'addr': addr, 'op': mnemonic, 'target': target})
        return {
            'available': True,
            'reason': '',
            'instructions': instructions[:120],
            'calls': calls[:80],
            'branches': branches[:80],
        }

    def _write_so_markdown(self, analysis):
        so_out = os.path.join(self.native_dir, f'{analysis.name}_functions.md')
        with open(so_out, 'w', encoding='utf-8') as f:
            f.write(f'# {analysis.name} JNI CFG\n\n')
            f.write(f'- arch: {analysis.arch}\n')
            f.write(f'- jni-functions: {len(analysis.jni_functions)}\n')
            f.write(f'- imports: {len(analysis.imports)}\n')
            f.write(f'- dangerous-imports: {len(analysis.dangerous_imports)}\n')
            f.write(f'- unanalyzable-imports: {len(analysis.unanalyzable)}\n\n')

            if not analysis.jni_details:
                f.write('## JNI CFG\n\n')
                f.write('- status: no exported `Java_*` JNI symbols found\n')
                if 'JNI_OnLoad' in analysis.exports or 'JNI_OnLoad' in analysis.imports:
                    f.write('- note: `JNI_OnLoad` present; native methods may be registered dynamically\n')
            else:
                f.write('## JNI CFG\n')
                for detail in analysis.jni_details[:20]:
                    cfg = self._disassemble_jni_function(analysis.path, detail['name'])
                    f.write(f'\n### {detail["name"]}\n\n')
                    f.write(f'- java: `{detail["java_class"]}.{detail["java_method"]}`\n')
                    f.write(f'- entry: `0x{detail["address"]:x}`\n')
                    f.write(f'- size: {detail["size"]}\n')
                    risk_tags = []
                    if analysis.dangerous_imports:
                        risk_tags.append('dangerous-imports')
                    if analysis.unanalyzable:
                        risk_tags.append('dynamic-resolution')
                    f.write(f'- risk-tags: {", ".join(risk_tags) if risk_tags else "none"}\n')
                    if not cfg['available']:
                        f.write(f'- cfg-status: {cfg["reason"]}\n')
                        continue
                    f.write(f'- instructions: {len(cfg["instructions"])}\n')
                    f.write(f'- calls: {len(cfg["calls"])}\n')
                    f.write(f'- branches: {len(cfg["branches"])}\n')
                    if cfg['calls']:
                        f.write('\n#### Calls\n')
                        for call in cfg['calls'][:30]:
                            f.write(f'- `0x{call["addr"]}` -> `{call["target"]}`\n')
                    if cfg['branches']:
                        f.write('\n#### Branches\n')
                        for br in cfg['branches'][:30]:
                            f.write(f'- `0x{br["addr"]}` `{br["op"]}` -> `{br["target"]}`\n')
                    if cfg['instructions']:
                        f.write('\n#### Instructions\n')
                        for ins in cfg['instructions'][:60]:
                            args = f' {ins["args"]}' if ins['args'] else ''
                            f.write(f'- `0x{ins["addr"]}` `{ins["op"]}{args}`\n')
                        if len(cfg['instructions']) > 60:
                            f.write(f'- ... +{len(cfg["instructions"]) - 60}\n')
                if len(analysis.jni_details) > 20:
                    f.write(f'\n- skipped-jni-cfg: {len(analysis.jni_details) - 20} (limit reached)\n')

            if analysis.dangerous_imports or analysis.unanalyzable:
                f.write('\n## Native Risk Imports\n')
                for fn in sorted(set(analysis.dangerous_imports + analysis.unanalyzable))[:80]:
                    f.write(f'- `{fn}`\n')

            non_jni_exports = [fn for fn in analysis.exports if not fn.startswith('Java_')]
            if non_jni_exports:
                f.write('\n## Other Exports\n')
                for fn in non_jni_exports[:40]:
                    f.write(f'- `{fn}`\n')
                if len(non_jni_exports) > 40:
                    f.write(f'- ... +{len(non_jni_exports) - 40}\n')

            if analysis.embedded_urls:
                f.write('\n## URLs\n')
                for u in analysis.embedded_urls[:20]:
                    f.write(f'- `{u}`\n')
            if analysis.embedded_ips:
                f.write('\n## IPs\n')
                for ip in analysis.embedded_ips[:20]:
                    f.write(f'- `{ip}`\n')
        return so_out

    def scan_native_so(self):
        """SO 调用链分析：函数提取 + 不可分析标记"""
        if not self.enable_so:
            self._log('[*] SO 分析已跳过')
            return
        self._log('[*] SO 调用链分析...')
        self._progress(75, 'ELF SO 分析')

        lib_dir = self.lib_dir
        if not os.path.exists(lib_dir):
            self._log('  [-] 无 lib 目录，跳过')
            return

        so_files = []
        for root, _, files in os.walk(lib_dir):
            for f in files:
                if f.endswith('.so'):
                    so_files.append(os.path.join(root, f))

        if not so_files:
            self._log('  [-] 未找到 .so 文件')
            return

        selected_so_files = self._select_native_so_files(so_files)
        skipped = len(so_files) - len(selected_so_files)
        self._log(f'  [+] 发现 {len(so_files)} 个 .so 文件，选择 {len(selected_so_files)} 个分析')
        if skipped:
            self._log(f'  [-] 跳过 {skipped} 个重复 ABI 副本')

        for so_path in selected_so_files:
            rel_path = os.path.relpath(so_path, lib_dir)
            self._log(f'  [*] 分析: {rel_path}')
            try:
                analysis = SOAnalysis(so_path)
                self.so_analyses.append(analysis)

                self._write_so_markdown(analysis)

                self.report['native_summary'].append(analysis.summary)
                if analysis.unanalyzable:
                    self._log(f'    ⚠️  {len(analysis.unanalyzable)} 个函数无法静态分析')
                if analysis.dangerous_imports:
                    self._log(f'    ⚠️  {len(analysis.dangerous_imports)} 个危险导入')
            except Exception as e:
                self._log(f'    [-] 分析失败: {e}')

        # Unanalyzable functions summary
        all_unanalyzable = []
        for a in self.so_analyses:
            for fn in a.unanalyzable:
                all_unanalyzable.append(f'{a.name}:{fn}')
        if all_unanalyzable:
            ua_path = os.path.join(self.native_dir, 'unanalyzable_functions.md')
            with open(ua_path, 'w', encoding='utf-8') as f:
                f.write('# Unanalyzable Native Functions\n\n')
                f.write(f'- count: {len(all_unanalyzable)}\n\n')
                for entry in all_unanalyzable:
                    so_name, fn_name = entry.split(':', 1)
                    lower = fn_name.lower()
                    if any(k in lower for k in ['dlopen', 'dlsym', 'syscall']):
                        risk = 'high'
                    elif any(k.lower() in lower for k in ['GetMethodID', 'FindClass', 'NewObject']):
                        risk = 'jni-reflection'
                    else:
                        risk = 'dynamic-call'
                    f.write(f'- `{so_name}` `{fn_name}` {risk}\n')
            self._log(f'[+] Marked {len(all_unanalyzable)} unanalyzable functions -> {ua_path}')

        self._log(f'[+] SO 分析完成: {len(self.so_analyses)} 个库')

    # ── SO 反编译 (angr CFG + 伪C / Capstone 回退) ─

    def build_call_graph(self):
        """
        全量 Java 调用图分析 (INP 风格)
        - 提取所有 Java 方法声明
        - 分析 Callers/Callees 关系
        - 跳过库函数/无效函数
        - 记录 native 方法边界
        """
        self._log('[*] 构建 Java 调用图 (Callers/Callees)...')
        self._progress(78, '构建调用图')
        if not os.path.exists(self.sources_dir):
            self.call_graph = {'methods': [], 'callers': {}, 'callees': {}, 'native_methods': [], 'total_calls': 0, 'loaded_libs': []}
            return

        from collections import defaultdict

        # 方法声明: modifiers return_type method_name(params) [throws] {|;
        decl_pat = re.compile(
            r'(?:(?:public|private|protected|static|final|abstract|synchronized|native)\s+)*'
            r'(?:<\w+(?:\s+extends\s+\w+)?>\s+)?'
            r'(\w+(?:\[\])*(?:<[^>]*>)?|\s*)\s+'
            r'(\w+)\s*\('
            r'([^)]*)\)\s*'
            r'(?:\s*throws\s+\w+(?:,\s*\w+)*)?\s*'
            r'(\{|;)'
        )
        # 方法调用: obj.method( 或 method(
        call_pat = re.compile(r'(?:this\.|super\.|[\w]+\.)?(\w+)\s*\(')
        skip_kw = {'if','while','for','switch','catch','return','throw','new','super','this','else','try','case','default'}

        methods = []
        loaded_libs = set()
        skipped_blacklist_dirs = 0
        lib_pat = re.compile(r'System\.(?:loadLibrary|load)\s*\(\s*"([^"]+)"\s*\)')
        cls_head_pat = re.compile(r'(?:public\s+)?(?:class|interface|enum)\s+(\w+)')
        java_file_count = 0
        total_call_pairs = 0
        # 流式构造正/反向映射 (set 直接去重，不再走 call_pairs 中间 list)
        callers = defaultdict(set)
        callees = defaultdict(set)
        MAX_SOURCE_BYTES = 5 * 1024 * 1024  # 单文件 >5MB 跳过 body 扫描，避免巨型生成类爆内存
        # JADX 的目录结构与包名一致。直接剪掉黑名单目录树，目录内文件不会被打开或枚举。
        for root, dirs, files in os.walk(self.sources_dir):
            skipped_blacklist_dirs += self._prune_source_dirs(root, dirs)
            if not self._should_scan_source_root(root):
                continue

            for f in files:
                if not f.endswith('.java'):
                    continue
                fpath = os.path.join(root, f)
                try:
                    fsize = os.path.getsize(fpath)
                except OSError:
                    continue
                # 非黑名单文件只打开、读取一次。
                try:
                    with open(fpath, 'r', encoding='utf-8', errors='ignore') as fh:
                        lines = fh.readlines()
                except Exception:
                    continue
                java_file_count += 1
                # 顺便扫 loadLibrary (仅在合理大小时扫全文，否则跳过尾部)
                if fsize <= MAX_SOURCE_BYTES:
                    loaded_libs.update(lib_pat.findall(''.join(lines)))
                else:
                    loaded_libs.update(lib_pat.findall(''.join(lines[:30])))
                rel = os.path.relpath(fpath, self.sources_dir)
                cm = cls_head_pat.search('\n'.join(lines[:20]))
                cls = cm.group(1) if cm else f.replace('.java', '')
                # 巨型文件只记录方法声明不扫 body (例如 R.java、自动生成代码)
                skip_body = fsize > MAX_SOURCE_BYTES
                # 收集当前文件所有方法声明
                file_methods = []
                for lineno, line in enumerate(lines, 1):
                    m = decl_pat.search(line)
                    if m:
                        md = {
                            'class': cls, 'method': m.group(2),
                            'return': m.group(1).strip() or 'void',
                            'params': m.group(3), 'file': rel,
                            'line': lineno, 'is_native': 'native' in line,
                            'has_body': m.group(4) == '{',
                        }
                        methods.append(md)
                        if not skip_body:
                            file_methods.append(md)
                # 同文件内立即扫 body 调用，直接累积到 callers/callees set (无中间 list)
                if file_methods:
                    file_methods.sort(key=lambda x: x['line'])
                    n_lines = len(lines)
                    for i, md in enumerate(file_methods):
                        if not md['has_body']:
                            continue
                        start = md['line'] - 1
                        end = file_methods[i + 1]['line'] - 1 if i + 1 < len(file_methods) else n_lines
                        caller_id = f'{md["class"]}.{md["method"]}'
                        callees_set = callees[caller_id]
                        for li in range(start, min(end, n_lines)):
                            for cm in call_pat.finditer(lines[li]):
                                name = cm.group(1)
                                if name not in skip_kw:
                                    if name not in callees_set:
                                        callees_set.add(name)
                                        callers[name].add(caller_id)
                                        total_call_pairs += 1
                # lines 离开作用域后自动释放

        self._java_file_count = java_file_count
        native_m = [m for m in methods if m['is_native']]
        self._log(
            f'  [+] 分析 {java_file_count} 个 Java 文件, 共 {len(methods)} 个方法, '
            f'其中 {len(native_m)} 个 native (包过滤跳过 {skipped_blacklist_dirs} 个目录树)'
        )

        # 3) set → list (一次性转换，无中间双倍 list)
        callers = {k: list(v) for k, v in callers.items()}
        callees = {k: list(v) for k, v in callees.items()}

        self.call_graph = {
            'methods': methods,
            'native_methods': native_m,
            'callers': callers,
            'callees': callees,
            'total_calls': total_call_pairs,
            'loaded_libs': list(loaded_libs),
        }
        self._log(f'  [+] 调用关系: {total_call_pairs} 对')
        if native_m:
            self.report['medium_risks'].append(f'Native 函数: {len(native_m)} 个声明, {total_call_pairs} 处调用')

    # ── 硬编码密钥检测 ─────────────────────

    def check_hardcoded_secrets(self):
        """检查硬编码密钥、密码、Token"""
        self._log('[*] 检查硬编码密钥...')
        self._progress(85, '检查密钥')
        patterns = [
            (r'(?i)(api[_-]?key|api[_-]?secret|app[_-]?secret|client[_-]?secret)\s*[:=]\s*["\']?([^\s"\']{6,})', '硬编码 API 密钥'),
            (r'(?i)(password|passwd|pwd)\s*[:=]\s*["\']?([^\s"\']{6,})', '硬编码密码'),
            (r'(?i)(token)\s*[:=]\s*["\']?([^\s"\']{6,})', '硬编码 Token'),
            (r'Log\.\w\s*\([^,]+,\s*["\'].*(?:token|password|secret|key)', '日志泄露敏感信息'),
        ]
        named_patterns = {desc: pat for pat, desc in patterns}
        named_patterns['__all_secrets__'] = r'(?i)(api[_-]?key|secret|token|password)\s*[:=]\s*["\']?([^\s"\']+)'
        matches_by_pattern = self.search_sources_multi(named_patterns)
        for _pat, desc in patterns:
            matches = matches_by_pattern[desc]
            if matches:
                self.report['high_risks'].append(f'{desc} ({len(matches)} 处)')
                self.report['findings'].setdefault('secret_leaks', {})[desc] = matches[:5]

        secrets = matches_by_pattern['__all_secrets__']
        if secrets:
            os.makedirs(self._sec_dir, exist_ok=True)
            with open(os.path.join(self._sec_dir, 'secrets.md'), 'w', encoding='utf-8') as f:
                f.write('\n'.join(secrets[:100]))
            self._log(f'  🔴 发现 {min(len(secrets), 100)} 个潜在密钥泄露')

    # ── AI 上下文导出 ─

    def export_ai_context(self):
        """生成 AI 上下文 — 包含所有发现 + 代码片段"""
        self._log('[*] 生成 AI 上下文...')
        self._progress(95, '生成 AI 上下文')

        lines = []
        apk_ts = datetime.now().strftime('%Y%m%d_%H%M%S')

        # Metadata header
        lines.append(f'- schema-version: 2.0')
        lines.append(f'- analysis-id: jadx-{self.apk_name}-{apk_ts}')
        lines.append(f'- analysis-focus: reverse-engineering')
        lines.append(f'- apk-name: {self.apk_name}')
        pkg = self.report["findings"].get("package", "unknown") or "unknown"
        ver = self.report["findings"].get("version", "unknown") or "unknown"
        lines.append(f'- package: {pkg}')
        lines.append(f'- version: {ver}')
        lines.append(f'- analysis-time: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}')
        lines.append(f'- export-type: jadx-decompile')
        lines.append('')

        # 1. Output Structure
        lines.append('## 1. Output Structure')
        lines.append('')
        lines.append('| Path | Description |')
        lines.append('|------|-------------|')
        lines.append('| `sources/` | JADX decompiled Java source. All application classes. |')
        if os.path.exists(os.path.join(self.export_dir, "smali", "sources")):
            lines.append('| `smali/sources/` | Smali intermediate code. Fallback when Java incomplete. |')
        lines.append('| `lib/` | Native .so libraries extracted from APK. |')
        lines.append('| `native_analysis/` | JNI-first native CFG summaries per selected .so. |')
        lines.append('| `methods/*.jsonl` | Method call graph by class. One JSON line per method: callers/callees. |')
        if self.enable_scan:
            lines.append('| `security/` | Security scan results: permissions, secrets, dangerous APIs. |')
        lines.append('| `file_index.md` | Full output index by section. |')
        lines.append('| `native_method_index.md` | Native method callers. |')
        lines.append('| `ai_context.md` | This file. Top-level analysis context. |')
        lines.append('')

        # 2. Source Statistics
        lines.append('## 2. Source Statistics')
        lines.append('')
        if os.path.exists(self.sources_dir):
            jc = self._java_file_count or sum(1 for _, _, fs in os.walk(self.sources_dir) for f in fs if f.endswith('.java'))
            lines.append(f'- java-files: {jc}')
        if os.path.exists(self.lib_dir):
            sc = len(self.so_analyses) if self.so_analyses else sum(1 for _, _, files in os.walk(self.lib_dir) for f in files if f.endswith('.so'))
            lines.append(f'- native-libs: {sc}')
        cg = self.call_graph
        if cg and cg.get('methods'):
            lines.append(f'- methods: {len(cg["methods"])}')
            lines.append(f'- native-methods: {len(cg.get("native_methods",[]))}')
            lines.append(f'- call-pairs: {cg.get("total_calls",0)}')
        if pkg != 'unknown':
            lines.append(f'- package: {pkg}')
            lines.append(f'- version: {ver}')
        lines.append('')

        # 3. Native JNI CFG
        if self.so_analyses:
            lines.append('## 3. Native JNI CFG')
            lines.append('')
            for a in self.so_analyses:
                lines.append(f'### {a.name} ({a.arch})')
                lines.append(f'- jni: {len(a.jni_functions)} | imports: {len(a.imports)} | risks: {len(a.dangerous_imports)}')
                for detail in a.jni_details[:12]:
                    lines.append(f'- `{detail["name"]}` -> `{detail["java_class"]}.{detail["java_method"]}`')
                if a.dangerous_imports:
                    lines.append(f'- risks: {"|".join(a.dangerous_imports)}')
                lines.append('')

        # 4. Native Method Table
        if cg and cg.get('native_methods'):
            lines.append('## 4. Native Method Table')
            lines.append('')
            lines.append('| class | method | file | callers |')
            lines.append('|-------|--------|------|---------|')
            for nd in cg['native_methods']:
                nc = len(cg.get('callers', {}).get(nd['method'], []))
                lines.append(f'| {nd["class"]} | {nd["method"]} | {nd["file"]} | {nc} |')
            lines.append('')
            loaded = cg.get('loaded_libs', [])
            if loaded:
                lines.append(f'- loaded-libraries: {", ".join(sorted(loaded))}')
                lines.append('')

        # 5. Security Findings
        if self.enable_scan:
            has_f = (self.report['high_risks'] or self.report['medium_risks']
                     or self.report['findings'].get('urls')
                     or self.report['findings'].get('dangerous_permissions'))
            lines.append('## 5. Security Findings')
            lines.append('')
            if not has_f:
                lines.append('(scan enabled - no issues detected)')
                lines.append('')
            else:
                lines.append('See `security/` directory for full reports.')
                lines.append('')
                packer_hits = self.report['findings'].get('packer', [])
                if packer_hits:
                    vendors = sorted({p.get('vendor', 'unknown') for p in packer_hits})
                    lines.append(f'### Packer ({len(vendors)} vendors, {len(packer_hits)} hits)')
                    for vendor in vendors[:10]:
                        lines.append(f'- {vendor}')
                    lines.append('')
                dp = self.report['findings'].get('dangerous_permissions', [])
                if dp:
                    lines.append(f'### Permissions ({len(dp)} dangerous)')
                    for p in dp:
                        lines.append(f'- {p}')
                    lines.append('')
                ex = [r for r in self.report['high_risks'] if '导出' in r]
                if ex:
                    lines.append('### Exported Components')
                    for r in ex:
                        lines.append(f'- {r}')
                    lines.append('')
                apis = self.report['findings'].get('dangerous_apis', {})
                if apis:
                    lines.append(f'### Dangerous APIs ({len(apis)} types)')
                    for name, matches in list(apis.items())[:6]:
                        lines.append(f'- {name} ({len(matches)}x)')
                        for m in matches[:2]:
                            parts = m.split(':', 2)
                            if len(parts) >= 3:
                                fp = os.path.relpath(parts[0], self.export_dir) if os.path.exists(parts[0]) else parts[0]
                                lines.append(f'  `{fp}:{parts[1]}`')
                    lines.append('')
                sdk = self.report['findings'].get('sdk', {})
                if sdk:
                    total = sum(len(v) for v in sdk.values())
                    lines.append(f'### SDK ({total})')
                    for cat, items in sdk.items():
                        lines.append(f'- {cat}: {", ".join(items)}')
                    lines.append('')
                urls = self.report['findings'].get('urls', [])
                if urls:
                    lines.append(f'### URLs ({len(urls)})')
                    for u in urls[:10]:
                        lines.append(f'- {u}')
                    if len(urls) > 10:
                        lines.append(f'- ... +{len(urls)-10}')
                    lines.append('')

        # 6. Analysis Directions
        lines.append('## 6. Analysis Directions')
        lines.append('')
        suggestions = []
        if self.so_analyses:
            ua = sum(len(a.unanalyzable) for a in self.so_analyses)
            if ua:
                suggestions.append(f'Trace {ua} unanalyzable native functions. See native_analysis/.')
        if self.report['high_risks']:
            suggestions.append(f'Verify {len(self.report["high_risks"])} high-risk findings in source.')
        apis = self.report['findings'].get('dangerous_apis', {})
        if apis:
            suggestions.append(f'Review {len(apis)} dangerous API types in security/.')
        if self.report['findings'].get('deep_links'):
            suggestions.append('Audit deep links for URL injection.')
        suggestions.append('Map data flows from sensitive API outputs.')
        suggestions.append('Review extracted URLs for insecure endpoints.')
        for i, s in enumerate(suggestions, 1):
            lines.append(f'{i}. {s}')
            lines.append('')

        lines.append('---')
        lines.append(f'JADX AI Analyzer | {self.apk_name} | {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}')

        with open(os.path.join(self.export_dir, 'ai_context.md'), 'w', encoding='utf-8') as f:
            f.write('\n'.join(lines))

        # report.json (conditional)
        has_findings = self.enable_scan and (
            self.report['high_risks'] or self.report['medium_risks']
            or self.report['findings'].get('urls')
            or self.report['findings'].get('dangerous_permissions')
            or self.report['findings'].get('sdk'))
        if has_findings:
            with open(os.path.join(self.export_dir, 'report.json'), 'w', encoding='utf-8') as f:
                json.dump(self.report, f, indent=2, ensure_ascii=False)
        self._log(f'[+] AI 上下文已生成: ai_context.md')

    # ── 文件索引 ──

    def export_file_index(self):
        """Generate a compact file_index.md for AI navigation."""
        self._log('[*] Generating file index...')
        lines = [
            '# File Index',
            '',
            f'- apk: {self.apk_name}',
            f'- package: {self.report["findings"].get("package", "unknown")}',
            f'- export-dir: {self.export_dir}',
            f'- analysis-time: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}',
            '',
        ]

        if os.path.exists(self.sources_dir):
            lines.append('## Source')
            pkg_path = self.report['findings'].get('package', '').replace('.', '/')
            if pkg_path and os.path.exists(os.path.join(self.sources_dir, pkg_path)):
                lines.append(f'- entry: `sources/{pkg_path}/`')
            total = self._java_file_count or sum(1 for _, _, fs in os.walk(self.sources_dir) for f in fs if f.endswith('.java'))
            lines.append(f'- files: {total}')
            lines.append('')

        cg = self.call_graph
        if cg and cg.get('methods'):
            lines.append('## Methods')
            lines.append('- path: `methods/*.jsonl`')
            lines.append(f'- methods: {len(cg["methods"])}')
            lines.append(f'- call-pairs: {cg.get("total_calls", 0)}')
            lines.append('')

        if self.so_analyses:
            lines.append('## Native')
            for a in self.so_analyses:
                lines.append(f'- `native_analysis/{a.name}_functions.md`: arch={a.arch}, exports={len(a.exports)}, imports={len(a.imports)}, jni={len(a.jni_functions)}, unanalyzable={len(a.unanalyzable)}')
            if any(a.unanalyzable for a in self.so_analyses):
                lines.append('- `native_analysis/unanalyzable_functions.md`')
            lines.append('- `native_call_chain.md`')
            if cg and cg.get('native_methods'):
                lines.append('- `native_method_index.md`')
            lines.append('')

        has_findings = (self.report['high_risks'] or self.report['medium_risks']
                        or self.report['findings'].get('urls')
                        or self.report['findings'].get('dangerous_permissions')
                        or self.report['findings'].get('sdk'))
        if self.enable_scan and has_findings:
            lines.append('## Security')
            lines.append(f'- `report.json`: high={len(self.report["high_risks"])}, medium={len(self.report["medium_risks"])}')
            if self.report['findings'].get('packer'):
                lines.append(f'- `security/packer.md`: hits={len(self.report["findings"]["packer"])}')
            if self.report['findings'].get('dangerous_permissions'):
                lines.append(f'- `security/permissions.md`: dangerous={len(self.report["findings"]["dangerous_permissions"])}')
            urls = self.report['findings'].get('urls', [])
            if urls:
                lines.append(f'- `security/urls_extracted.md`: urls={len(urls)}')
            sdk = self.report['findings'].get('sdk', {})
            if sdk:
                lines.append(f'- sdk-count: {sum(len(v) for v in sdk.values())}')
            lines.append('')

        with open(os.path.join(self.export_dir, 'file_index.md'), 'w', encoding='utf-8') as f:
            f.write('\n'.join(lines))
        self._log(f'[+] File index generated: file_index.md')


    # ── Smali 回退 ────────────────────

    def _smali_fallback(self):
        """从 smali 补全 call_graph 中缺失的方法声明"""
        smali_dir = os.path.join(self.export_dir, 'smali', 'sources')
        if not os.path.exists(smali_dir):
            smali_dir = os.path.join(self.export_dir, 'smali')
        if not os.path.exists(smali_dir):
            return

        existing = {(m['class'], m['method']) for m in self.call_graph.get('methods', [])}
        method_pat = re.compile(r'\.method\s+(?:\w+\s+)*(\w+)\(([^)]*)\)(\w*)')
        cls_pat = re.compile(r'\.class\s+(?:\w+\s+)*L([\w/$]+);')
        added = 0
        for root, _, files in os.walk(smali_dir):
            for f in files:
                if not f.endswith('.smali'):
                    continue
                try:
                    with open(os.path.join(root, f), 'r', encoding='utf-8', errors='ignore') as fh:
                        lines = fh.readlines()
                except Exception:
                    continue
                cls_name = None
                for line in lines[:8]:
                    m = cls_pat.search(line)
                    if m:
                        cls_name = m.group(1).replace('/', '.').replace('$', '.')
                        break
                if not cls_name:
                    cls_name = f.replace('.smali', '').replace('/', '.')
                for line in lines:
                    m = method_pat.search(line)
                    if m:
                        mname = m.group(1)
                        if mname in ('<init>', '<clinit>'):
                            mname = f'_{mname[1:-1]}'
                        if (cls_name, mname) not in existing:
                            self.call_graph.setdefault('methods', []).append({
                                'class': cls_name, 'method': mname,
                                'return': m.group(3) or 'void',
                                'params': m.group(2),
                                'file': os.path.relpath(os.path.join(root, f), smali_dir) if os.path.exists(os.path.join(root, f)) else f,
                                'line': 0, 'is_native': 'native' in line,
                                'has_body': False, 'cfg': '(from smali)',
                            })
                            existing.add((cls_name, mname))
                            added += 1
        if added:
            self._log(f'  [+] smali 回退: 补全 {added} 个方法')

    # ── CFG 构建 (tree-sitter) ──────────

    def build_cfg(self):
        """使用 tree-sitter 为每个 Java 方法生成 CFG 文本摘要"""
        if not self.call_graph.get('methods'):
            return
        try:
            from tree_sitter import Language, Parser
            import tree_sitter_java as tsjava
            lang = Language(tsjava.language())
            parser = Parser(lang)
        except Exception as e:
            self._log(f'  [-] tree-sitter 不可用, CFG 跳过 ({str(e)[:50]})')
            return

        self._log('[*] 构建 CFG (tree-sitter)...')
        self._progress(80, '构建 CFG')
        # 按文件分组, 一次 parse 全量方法
        file_methods = {}
        for m in self.call_graph['methods']:
            file_methods.setdefault(m['file'], []).append(m)

        native_names = {nm['method'] for nm in self.call_graph.get('native_methods', [])}
        for fname, methods in file_methods.items():
            fpath = os.path.join(self.sources_dir, fname)
            if not os.path.exists(fpath):
                continue
            try:
                with open(fpath, 'r', encoding='utf-8', errors='ignore') as fh:
                    source = fh.read()
            except Exception:
                continue

            try:
                tree = parser.parse(bytes(source, 'utf8'))
            except Exception:
                continue
            source_lines = source.split('\n')

            # 找到每个方法声明节点
            decl_nodes = _find_method_decls(tree.root_node, source_lines)
            for m in methods:
                key = f'{m["class"]}.{m["method"]}'
                node = decl_nodes.get(key)
                if node:
                    lines = self._cfg_node_text(node, source_lines, native_names)
                    m['cfg'] = '\n'.join(lines)
                else:
                    m['cfg'] = '(no body)'

        native_cnt = sum(1 for m in self.call_graph['methods'] if m.get('is_native'))
        cfg_cnt = sum(1 for m in self.call_graph['methods'] if m.get('cfg'))
        self._log(f'  [+] CFG: {cfg_cnt} 个方法 (native: {native_cnt})')

    @staticmethod
    def _cfg_node_text(node, lines, native_names, depth=0):
        """从 tree-sitter AST 节点生成 CFG 文本行"""
        out = []
        prefix = '  ' * depth
        t = node.type
        # 从 AST 提取源码行
        start_line = node.start_point[0] if node.start_point else 0
        end_line = node.end_point[0] if node.end_point else 0
        node_text = _node_source(node, lines)

        if t == 'method_declaration':
            name = _node_field_text(node, 'name', lines)
            out.append(f'{prefix}METHOD: {name}')
            body = _node_child_by_field(node, 'body')
            if body:
                for c in body.children:
                    out.extend(APKAnalyzer._cfg_node_text(c, lines, native_names, depth + 1))
            return out

        if t == 'if_statement':
            cond = _node_child_by_field(node, 'condition')
            cond_text = _node_source(cond, lines) if cond else '?'
            out.append(f'{prefix}IF: {cond_text}')
            cons = _node_child_by_field(node, 'consequence')
            if cons:
                out.append(f'{prefix}  THEN:')
                for c in cons.children:
                    out.extend(APKAnalyzer._cfg_node_text(c, lines, native_names, depth + 2))
            alt = _node_child_by_field(node, 'alternative')
            if alt:
                out.append(f'{prefix}  ELSE:')
                for c in alt.children:
                    out.extend(APKAnalyzer._cfg_node_text(c, lines, native_names, depth + 2))
            return out

        if t in ('for_statement', 'while_statement', 'do_statement'):
            cond_text = _node_source(_node_child_by_field(node, 'condition'), lines) or ''
            out.append(f'{prefix}LOOP: {cond_text}')
            body = _node_child_by_field(node, 'body')
            if body:
                for c in body.children:
                    out.extend(APKAnalyzer._cfg_node_text(c, lines, native_names, depth + 1))
            return out

        if t == 'break_statement':
            out.append(f'{prefix}BREAK')
            return out

        if t == 'continue_statement':
            out.append(f'{prefix}CONTINUE')
            return out

        if t == 'return_statement':
            val = node_text.replace('return', '').strip().rstrip(';')
            out.append(f'{prefix}RETURN: {val}')
            return out

        if t == 'method_invocation':
            name_node = node.children[0] if node.children else None
            call_name = _node_source(name_node, lines) if name_node else ''
            tag = ' [native]' if call_name in native_names else ''
            out.append(f'{prefix}CALL: {call_name}{tag}')
            return out

        if t in ('local_variable_declaration', 'expression_statement', 'throw_statement'):
            out.append(f'{prefix}{node_text}')
            return out

        if t == 'try_statement':
            out.append(f'{prefix}TRY')
            for c in node.children:
                out.extend(APKAnalyzer._cfg_node_text(c, lines, native_names, depth + 1))
            return out

        if t in ('catch_clause', 'finally_clause'):
            out.append(f'{prefix}{t.upper()}')
            for c in node.children:
                out.extend(APKAnalyzer._cfg_node_text(c, lines, native_names, depth + 1))
            return out

        # 递归子节点
        if node.children:
            for c in node.children:
                out.extend(APKAnalyzer._cfg_node_text(c, lines, native_names, depth))
        return out

    # ── 方法级输出 (INP 风格) ──────────

    def export_methods(self):
        """导出 methods/*.jsonl — 每类一个文件，每行一个方法，短字段，仅调用关系"""
        methods = self.call_graph.get('methods', [])
        if not methods:
            return
        self._log('[*] 导出 methods/*.jsonl...')
        self._progress(85, '导出 methods/*.jsonl')
        methods_dir = os.path.join(self.export_dir, 'methods')
        os.makedirs(methods_dir, exist_ok=True)

        callers_map = self.call_graph.get('callers', {})
        callees_map = self.call_graph.get('callees', {})
        known = {f'{mm["class"]}.{mm["method"]}' for mm in methods}

        # 按类分组写入
        class_methods = {}
        for m in methods:
            class_methods.setdefault(m['class'], []).append(m)

        files_written = 0
        total_lines = 0
        for cls, cls_methods in class_methods.items():
            safe_cls = cls.replace('<', '_').replace('>', '_').replace(',', '_').replace('$', '.')
            fpath = os.path.join(methods_dir, f'{safe_cls}.jsonl')
            # 文件名过长时用 hash
            if len(os.path.basename(fpath)) > 200:
                fpath = os.path.join(methods_dir, f'{hash(cls)}.jsonl')
            # 逐行写入，不累积 cls_lines 到内存
            try:
                with open(fpath, 'w', encoding='utf-8') as f:
                    for idx, m in enumerate(cls_methods):
                        mname = m['method']
                        is_native = m.get('is_native', False)
                        obj = {
                            'm': mname,
                            'f': f'{m["file"]}:{m.get("line","?")}',
                            't': 'n' if is_native else 'd',
                        }
                        callers = callers_map.get(mname, [])
                        callees = callees_map.get(f'{cls}.{mname}', [])
                        callees_known = [c for c in callees if c in known]
                        if callers:
                            obj['ca'] = callers[:40]
                        if callees_known:
                            obj['ce'] = callees_known[:40]
                        f.write(json.dumps(obj, ensure_ascii=False))
                        f.write('\n')
                        total_lines += 1
            except OSError:
                continue
            files_written += 1

        self._log(f'  [+] methods/  ({files_written} 个文件, {total_lines} 个方法)')

    # ── 全流程编排 ─────────────────────────

    def run(self):
        """执行全部分析流程"""
        start_time = time.perf_counter()
        self._log(f'[*] 开始分析: {self.apk_path}  (type: {self.file_ext})')
        self._progress(0, '启动')

        # Phase 0: Early packer check (仅 APK 类文件)
        if self.enable_scan and self.is_apk_like:
            self.detect_packer()

        # Phase 1: 反编译 (JAR/CLASS 优先 CFR，其余走 JADX)
        ok = self.run_decompiler()
        if not ok:
            self._log('[!] 反编译未完成，但继续后续分析')

        # Phase 2: Smali (仅 APK 类文件)
        if self.enable_smali and self.is_apk_like:
            self.run_smali()

        # Phase 3: Extract libs from APK (仅 APK 类文件)
        if self.is_apk_like:
            self._extract_libs_from_apk()

        # Phase 3.5: 基础元数据 (包名/版本 — 始终执行)
        self._extract_basic_metadata()

        # Phase 3.6: 确认源码扫描包；GUI 15 秒无操作时自动选择全部非黑名单包
        self.select_source_packages()

        # Phase 4: Security scan (扫描 Manifest 仅 APK; 其余通用)
        if self.enable_scan:
            if self.is_apk_like:
                self.analyze_manifest()
            self.extract_urls()
            self.detect_sdk()
            self.dangerous_apis()
            self.check_hardcoded_secrets()

        # Phase 5: Java 调用图 (Callers/Callees)
        self.build_call_graph()
        if self.is_apk_like:
            self._smali_fallback()

        # Phase 6: ELF SO 分析 (辅助)
        if self.enable_so:
            self.scan_native_so()

        # Phase 7: Export
        self.export_file_index()
        self.export_methods()
        self.export_ai_context()
        self._export_structured_findings()

        self._progress(100, '分析完成')
        elapsed_seconds = time.perf_counter() - start_time
        elapsed = _format_duration(elapsed_seconds)
        self.report['elapsed_seconds'] = round(elapsed_seconds, 2)
        self._log(f'[*] Analysis complete in {elapsed}. Output: {self.export_dir}')
        return self.report


# ── 结构化发现导出 ─

    def _export_structured_findings(self):
        """Export compact Markdown findings."""
        sec_base = self._sec_dir if self.enable_scan else None

        if sec_base and self.report['findings'].get('permissions'):
            os.makedirs(sec_base, exist_ok=True)
            perms = self.report['findings']['permissions']
            perms_path = os.path.join(sec_base, 'permissions.md')
            dangerous = set(self.report['findings'].get('dangerous_permissions', []))
            with open(perms_path, 'w', encoding='utf-8') as f:
                f.write('# Permissions\n\n')
                f.write(f'- package: {self.report["findings"].get("package", "unknown")}\n')
                f.write(f'- total: {len(perms)}\n')
                f.write(f'- dangerous: {len(dangerous)}\n\n')
                for p in perms:
                    risk = 'high' if p in dangerous else 'info'
                    f.write(f'- `{p}` {risk}\n')
            self._log(f'[+] Permissions report: permissions.md')

        if sec_base and self.report['findings'].get('urls'):
            urls = self.report['findings']['urls']
            urls_path = os.path.join(sec_base, 'urls_extracted.md')
            with open(urls_path, 'w', encoding='utf-8') as f:
                f.write('# Extracted URLs\n\n')
                f.write(f'- apk: {self.apk_name}\n')
                f.write(f'- total: {len(urls)}\n\n')
                for u in urls:
                    f.write(f'- `{u}`\n')
            self._log(f'[+] URL report: urls_extracted.md ({len(urls)} items)')

        if sec_base and self.report['findings'].get('packer'):
            os.makedirs(sec_base, exist_ok=True)
            hits = self.report['findings']['packer']
            packer_path = os.path.join(sec_base, 'packer.md')
            by_vendor = {}
            for hit in hits:
                by_vendor.setdefault(hit.get('vendor', 'unknown'), []).append(hit)
            with open(packer_path, 'w', encoding='utf-8') as f:
                f.write('# Packer Detection\n\n')
                f.write(f'- total-hits: {len(hits)}\n')
                f.write(f'- vendors: {len(by_vendor)}\n\n')
                for vendor in sorted(by_vendor):
                    f.write(f'## {vendor}\n\n')
                    for hit in by_vendor[vendor][:80]:
                        f.write(f'- {hit.get("type", "?")}: `{hit.get("signature", "")}` -> `{hit.get("file", "")}`\n')
                    f.write('\n')
            self._log(f'[+] Packer report: packer.md')

        if self.so_analyses:
            ncc_path = os.path.join(self.export_dir, 'native_call_chain.md')
            with open(ncc_path, 'w', encoding='utf-8') as f:
                f.write('# Native JNI CFG Summary\n\n')
                f.write(f'- apk: {self.apk_name}\n\n')
                for a in self.so_analyses:
                    f.write(f'## {a.name}\n\n')
                    f.write(f'- arch: {a.arch}\n')
                    f.write(f'- jni-functions: {len(a.jni_functions)}\n')
                    f.write(f'- imports: {len(a.imports)}\n')
                    f.write(f'- dangerous-imports: {len(a.dangerous_imports)}\n')
                    f.write(f'- unanalyzable-imports: {len(a.unanalyzable)}\n')
                    if a.jni_details:
                        f.write('\n### JNI Entry Points\n')
                        for detail in a.jni_details[:40]:
                            f.write(f'- `{detail["name"]}` -> `{detail["java_class"]}.{detail["java_method"]}` @ `0x{detail["address"]:x}` size={detail["size"]}\n')
                    else:
                        f.write('\n### JNI Entry Points\n')
                        f.write('- none exported as `Java_*`\n')
                        if 'JNI_OnLoad' in a.exports or 'JNI_OnLoad' in a.imports:
                            f.write('- `JNI_OnLoad` present; check dynamic registration\n')
                    if a.dangerous_imports or a.unanalyzable:
                        f.write('\n### Risk Imports\n')
                        for fn in sorted(set(a.dangerous_imports + a.unanalyzable))[:40]:
                            f.write(f'- `{fn}`\n')
                    f.write('\n')
            self._log(f'[+] Native JNI CFG summary: native_call_chain.md')

        cg2 = self.call_graph
        if cg2 and cg2.get('native_methods'):
            nmi_path = os.path.join(self.export_dir, 'native_method_index.md')
            with open(nmi_path, 'w', encoding='utf-8') as f:
                f.write('# Native Method Index\n\n')
                f.write(f'- apk: {self.apk_name}\n')
                f.write(f'- total-methods: {len(cg2["methods"])}\n')
                f.write(f'- total-call-pairs: {cg2["total_calls"]}\n')
                f.write(f'- native-methods: {len(cg2["native_methods"])}\n\n')
                for nd in cg2['native_methods']:
                    cid = f'{nd["class"]}.{nd["method"]}'
                    f.write(f'## {cid}\n\n')
                    f.write(f'- file: `{nd["file"]}`\n')
                    f.write(f'- return: `{nd["return"]}`\n')
                    callers_list = cg2.get('callers', {}).get(cid, [])
                    f.write(f'- callers: {len(callers_list)}\n')
                    for cl in callers_list[:10]:
                        f.write(f'  - `{cl}`\n')
                    f.write('\n')
            self._log(f'[+] Native method index: native_method_index.md')


# ──────────────────────────────────────────────

def run_cli(args):
    """命令行模式 (支持 --batch 批量)"""
    apk_paths = []
    if args.batch:
        base = args.apk
        if not os.path.isdir(base):
            print(f'[-] --batch 模式需要目录: {base}')
            sys.exit(1)
        exts_lower = {e.lower() for e in SUPPORTED_EXTS}
        apk_paths = [
            os.path.join(base, f) for f in sorted(os.listdir(base))
            if os.path.isfile(os.path.join(base, f))
            and Path(f).suffix.lower() in exts_lower
        ]
        if not apk_paths:
            exts_str = ', '.join(sorted(SUPPORTED_EXTS))
            print(f'[-] 目录中无受支持的文件 ({exts_str}): {base}')
            sys.exit(1)
        ext_counts = {}
        for p in apk_paths:
            e = Path(p).suffix.lower()
            ext_counts[e] = ext_counts.get(e, 0) + 1
        ext_summary = ', '.join(f'{k}={v}' for k, v in sorted(ext_counts.items()))
        print(f'[*] 批量分析: {len(apk_paths)} 个文件 ({ext_summary})')
    else:
        apk_paths = [args.apk]

    for i, apk in enumerate(apk_paths):
        if len(apk_paths) > 1:
            print(f'\n{"="*60}')
            print(f'[{i+1}/{len(apk_paths)}] {os.path.basename(apk)}')
            print(f'{"="*60}')
        try:
            analyzer = APKAnalyzer(
                apk_path=apk,
                output_dir=args.output,
                jadx_path=args.jadx,
                decompiler=args.decompiler,
                cfr_path=args.cfr,
                enable_smali=False,
                enable_scan=not args.no_scan,
                enable_so=not args.no_so,
            )
            analyzer.run()
        except FileNotFoundError as e:
            print(f'[-] {e}')
            if not args.batch:
                sys.exit(1)
        except Exception as e:
            print(f'[-] 分析失败: {e}')
            import traceback
            traceback.print_exc()
            if not args.batch:
                sys.exit(1)


# ──────────────────────────────────────────────
# GUI (Tkinter)
# ──────────────────────────────────────────────

def run_gui():
    """GUI 模式 (默认) — ttkbootstrap"""
    import tkinter as tk  # always needed for constants (BOTH, END, etc.)
    HAS_TTKB = False
    try:
        import ttkbootstrap as ttk
        from ttkbootstrap.widgets.scrolled import ScrolledText
        HAS_TTKB = True
    except (ImportError, AttributeError):
        try:
            import ttkbootstrap as ttk
            from ttkbootstrap.scrolled import ScrolledText
            HAS_TTKB = True
        except ImportError:
            pass
    if not HAS_TTKB:
        import tkinter.ttk as ttk
        from tkinter.scrolledtext import ScrolledText
        from tkinter import filedialog, messagebox

    from tkinter import filedialog, messagebox

    LANG = {
        "zh": {
            "title":"JADX AI Analyzer","ready":"就绪","running":"运行中...",
            "input":"输入设置","apk":"Java/Android 文件:","jadx":"JADX 路径:",
            "browse":"浏览","change":"更改",
            "options":"分析选项","cb_so":"SO 调用链分析",
            "cb_scan":"安全风险合规检查","cb_smali":"导出 Smali",
            "cb_batch":"批量模式","start":"开始分析","open":"打开输出目录",
            "result":"结果概览","high":"高风险:","med":"中风险:","low":"信息:",
            "so":"SO 分析:","export":"输出目录:",
            "log":"运行日志","lang":"语言:","theme":"主题:",
            "done":"分析全部完成！","fail":"分析失败","sel_apk":"请先选择文件",
            "apk_missing":"文件不存在","jadx_not_found":"未找到 JADX，请手动指定",
            "decompiler":"反编译器:","decomp_auto":"auto (JAR→CFR, 其余→JADX)",
            "decomp_cfr":"CFR (JAR/CLASS, 更快)","decomp_jadx":"JADX (全部)",
            "cfr_auto":"自动检测 bin/cfr.jar",
            "pkg_title":"选择源码扫描包","pkg_available":"可扫描包",
            "pkg_blocked":"黑名单（不会读取）","pkg_select_all":"全选",
            "pkg_clear":"清空","pkg_confirm":"分析所选",
            "pkg_countdown":"秒后自动全选并继续",
        },
        "en": {
            "title":"JADX AI Analyzer","ready":"Ready","running":"Running...",
            "input":"Input","apk":"File (APK/JAR/AAR/DEX/CLASS):","jadx":"JADX Path:",
            "browse":"Browse","change":"Change",
            "options":"Options","cb_so":"SO Call Chain Analysis",
            "cb_scan":"Security Risk Scan","cb_smali":"Export Smali",
            "cb_batch":"Batch Mode","start":"Start Analysis","open":"Open Output",
            "result":"Results","high":"High Risk:","med":"Medium Risk:","low":"Info:",
            "so":"SO Analysis:","export":"Output:",
            "log":"Log","lang":"Language:","theme":"Theme:",
            "done":"Analysis complete!","fail":"Analysis failed","sel_apk":"Select a file first",
            "apk_missing":"File not found","jadx_not_found":"JADX not found, please specify manually",
            "decompiler":"Decompiler:","decomp_auto":"auto (JAR→CFR, others→JADX)",
            "decomp_cfr":"CFR (JAR/CLASS, faster)","decomp_jadx":"JADX (all)",
            "cfr_auto":"auto-detect bin/cfr.jar",
            "pkg_title":"Select source packages","pkg_available":"Available packages",
            "pkg_blocked":"Blacklist (not read)","pkg_select_all":"Select all",
            "pkg_clear":"Clear","pkg_confirm":"Analyze selected",
            "pkg_countdown":"s until all packages are selected automatically",
        },
    }

    class AnalysisGUI:
        def __init__(self, master):
            self.master = master
            self.lang = "zh"
            self.l = LANG[self.lang]
            master.title(self.l["title"])

            sw = master.winfo_screenwidth()
            sh = master.winfo_screenheight()
            w, h = int(sw * 0.40), int(sh * 0.65)
            master.geometry(f"{w}x{h}+{(sw-w)//2}+{(sh-h)//2}")
            master.minsize(700, 600)

            self.running = False
            self.analyzer = None
            self.analysis_thread = None

            self._create_widgets()
            self._auto_jadx()

        def tr(self):
            self.l = LANG[self.lang]
            self._update_lang()

        def _create_widgets(self):
            mf = ttk.Frame(self.master, padding=15)
            mf.pack(fill=tk.BOTH, expand=True)

            # ── 语言/主题行 ──
            top = ttk.Frame(mf)
            top.pack(fill=tk.X, pady=(0,5))
            ttk.Label(top, text=self.l["lang"]).pack(side=tk.LEFT)
            self.lang_cb = ttk.Combobox(top, values=["zh","en"], width=5, state="readonly")
            self.lang_cb.set("zh")
            self.lang_cb.pack(side=tk.LEFT, padx=3)
            self.lang_cb.bind("<<ComboboxSelected>>", lambda e: self._on_lang())

            ttk.Label(top, text=self.l["theme"]).pack(side=tk.LEFT, padx=(15,0))
            themes = ["darkly","cyborg","superhero","vapor","pulse","flatly","litera"]
            self.theme_cb = ttk.Combobox(top, values=themes, width=10, state="readonly")
            self.theme_cb.set("darkly")
            self.theme_cb.pack(side=tk.LEFT, padx=3)
            self.theme_cb.bind("<<ComboboxSelected>>", lambda e: self._on_theme())

            # ── 输入区 ──
            ig = ttk.LabelFrame(mf, text=self.l["input"])
            ig.pack(fill=tk.X, pady=3, ipady=3)
            self._ig_label = ig
            ttk.Label(ig, text=self.l["apk"]).grid(row=0, column=0, sticky=tk.W)
            self.apk_var = tk.StringVar()
            ttk.Entry(ig, textvariable=self.apk_var).grid(row=0, column=1, sticky=tk.EW, padx=5)
            ttk.Button(ig, text=self.l["browse"], command=self._browse_apk).grid(row=0, column=2)
            ttk.Label(ig, text=self.l["jadx"]).grid(row=1, column=0, sticky=tk.W, pady=(4,0))
            self.jadx_var = tk.StringVar()
            self.jadx_entry = ttk.Entry(ig, textvariable=self.jadx_var, state="readonly")
            self.jadx_entry.grid(row=1, column=1, sticky=tk.EW, padx=5, pady=(4,0))
            ttk.Button(ig, text=self.l["change"], command=self._browse_jadx).grid(row=1, column=2, pady=(4,0))
            ttk.Label(ig, text=self.l["decompiler"]).grid(row=2, column=0, sticky=tk.W, pady=(4,0))
            self.decomp_cb = ttk.Combobox(ig, values=["auto", "cfr", "jadx"],
                                          state="readonly", width=16)
            self.decomp_cb.set("auto")
            self.decomp_cb.grid(row=2, column=1, sticky=tk.EW, padx=5, pady=(4,0))
            ttk.Label(ig, text=self.l["cfr_auto"], foreground="gray").grid(row=2, column=2, sticky=tk.W, pady=(4,0), padx=(5,0))
            ig.columnconfigure(1, weight=1)

            # ── 选项区 ──
            og = ttk.LabelFrame(mf, text=self.l["options"])
            og.pack(fill=tk.X, pady=3)
            self._og_label = og
            self.so_var = tk.BooleanVar(value=True)
            self.scan_var = tk.BooleanVar(value=True)
            self.smali_var = tk.BooleanVar(value=False)
            self.batch_var = tk.BooleanVar(value=False)
            cb1 = ttk.Checkbutton(og, text=self.l["cb_so"], variable=self.so_var)
            cb1.grid(row=0, column=0, sticky=tk.W, padx=5, pady=2)
            cb2 = ttk.Checkbutton(og, text=self.l["cb_scan"], variable=self.scan_var)
            cb2.grid(row=0, column=1, sticky=tk.W, padx=5, pady=2)
            cb3 = ttk.Checkbutton(og, text=self.l["cb_smali"], variable=self.smali_var)
            cb3.grid(row=0, column=2, sticky=tk.W, padx=5, pady=2)
            cb4 = ttk.Checkbutton(og, text=self.l["cb_batch"], variable=self.batch_var, command=self._on_batch_toggle)
            cb4.grid(row=0, column=3, sticky=tk.W, padx=5, pady=2)
            self._og_checkbuttons = [cb1, cb2, cb3, cb4]
            og.columnconfigure(0, weight=1)

            # ── 控制区 ──
            cf = ttk.Frame(mf)
            cf.pack(fill=tk.X, pady=3)
            self.start_btn = ttk.Button(cf, text=self.l["start"], command=self._start_analysis)
            self.start_btn.pack(side=tk.LEFT, padx=3)
            self.open_btn = ttk.Button(cf, text=self.l["open"], command=self._open_output, state=tk.DISABLED)
            self.open_btn.pack(side=tk.LEFT, padx=3)

            # ── 进度 ──
            pf = ttk.Frame(mf)
            pf.pack(fill=tk.X, pady=2)
            self.progress = ttk.Progressbar(pf, mode="determinate")
            self.progress.pack(fill=tk.X)
            self.status_var = tk.StringVar(value=self.l["ready"])
            ttk.Label(pf, textvariable=self.status_var).pack(anchor=tk.W)

            # ── 结果概览 ──
            rg = ttk.LabelFrame(mf, text=self.l["result"])
            rg.pack(fill=tk.X, pady=3, ipady=3)
            self._rg_label = rg

            gf = ttk.Frame(rg)
            gf.pack(fill=tk.X, padx=5, pady=5)
            self.high_var = tk.StringVar(value=f'  {self.l["high"]} --')
            self.med_var = tk.StringVar(value=f'  {self.l["med"]} --')
            self.low_var = tk.StringVar(value=f'  {self.l["low"]} --')
            self.so_rvar = tk.StringVar(value=f'  {self.l["so"]} --')
            self.export_var = tk.StringVar(value=f'  {self.l["export"]} --')
            ttk.Label(gf, textvariable=self.high_var, foreground="#e74c3c").grid(row=0, column=0, sticky=tk.W, padx=10)
            ttk.Label(gf, textvariable=self.med_var, foreground="#f39c12").grid(row=0, column=1, sticky=tk.W, padx=10)
            ttk.Label(gf, textvariable=self.low_var).grid(row=0, column=2, sticky=tk.W, padx=10)
            ttk.Label(gf, textvariable=self.so_rvar).grid(row=1, column=0, sticky=tk.W, padx=10)
            ttk.Label(gf, textvariable=self.export_var).grid(row=1, column=1, columnspan=2, sticky=tk.W, padx=10)

            # ── 日志终端 (dark style) ──
            lg = ttk.LabelFrame(mf, text=self.l["log"])
            lg.pack(fill=tk.BOTH, expand=True, pady=3)
            self._lg_label = lg
            if HAS_TTKB:
                self.log_text = ScrolledText(lg, height=10, font=("Consolas", 10),
                    bootstyle="dark", autohide=True)
            else:
                self.log_text = ScrolledText(lg, height=10, font=("Consolas", 10),
                    bg="#1a1a2e", fg="#00ff88", insertbackground="#00ff88")
            self.log_text.pack(fill=tk.BOTH, expand=True)

        def _update_lang(self):
            self.master.title(self.l["title"])
            self.start_btn.config(text=self.l["start"])
            self.open_btn.config(text=self.l["open"])
            self.status_var.set(self.l["ready"])
            self.high_var.set(f'  {self.l["high"]} --')
            self.med_var.set(f'  {self.l["med"]} --')
            self.low_var.set(f'  {self.l["low"]} --')
            self.so_rvar.set(f'  {self.l["so"]} --')
            self.export_var.set(f'  {self.l["export"]} --')
            # Update LabelFrames
            self._ig_label.config(text=self.l["input"])
            self._og_label.config(text=self.l["options"])
            self._rg_label.config(text=self.l["result"])
            self._lg_label.config(text=self.l["log"])
            # Update checkbuttons
            texts = [self.l["cb_so"], self.l["cb_scan"], self.l["cb_smali"], self.l["cb_batch"]]
            for cb, txt in zip(self._og_checkbuttons, texts):
                cb.config(text=txt)

        def _on_lang(self):
            self.lang = self.lang_cb.get()
            self.tr()

        def _on_theme(self):
            try:
                self.master.style.theme_use(self.theme_cb.get())
            except Exception:
                pass

        def _log(self, msg):
            def _do():
                self.log_text.insert(tk.END, msg + "\n")
                self.log_text.see(tk.END)
            if threading.current_thread() is threading.main_thread():
                _do()
            else:
                self.master.after(0, _do)

        def _progress(self, percent, status=""):
            def _do():
                self.progress["value"] = percent
                if status:
                    self.status_var.set(status)
            if threading.current_thread() is threading.main_thread():
                _do()
            else:
                self.master.after(0, _do)

        def _confirm_packer_continue(self, hits):
            vendors = sorted({h.get('vendor', 'unknown') for h in hits})
            preview = '\n'.join(f'- {v}' for v in vendors[:8])
            if len(vendors) > 8:
                preview += f'\n- ... +{len(vendors) - 8}'
            msg = f'Packer detected ({len(hits)} hits):\n\n{preview}\n\nContinue analysis?'

            if threading.current_thread() is threading.main_thread():
                return messagebox.askyesno('Packer detected', msg)

            done = threading.Event()
            result = {'continue': False}

            def _ask():
                result['continue'] = messagebox.askyesno('Packer detected', msg)
                done.set()

            self.master.after(0, _ask)
            done.wait()
            return result['continue']

        def _select_packages(self, available, blacklisted):
            """在主线程显示包选择窗口，工作线程等待用户选择或 15 秒自动继续。"""
            if not available:
                return set()

            done = threading.Event()
            result = {'selected': {package for package, _ in available}}

            def _show():
                dialog = tk.Toplevel(self.master)
                dialog.title(self.l['pkg_title'])
                dialog.transient(self.master)
                dialog.grab_set()
                dialog.geometry('780x520')
                dialog.minsize(680, 420)

                outer = ttk.Frame(dialog, padding=12)
                outer.pack(fill=tk.BOTH, expand=True)

                countdown_var = tk.StringVar()
                ttk.Label(outer, textvariable=countdown_var).pack(anchor=tk.W, pady=(0, 8))

                lists = ttk.Frame(outer)
                lists.pack(fill=tk.BOTH, expand=True)
                lists.columnconfigure(0, weight=3)
                lists.columnconfigure(1, weight=2)
                lists.rowconfigure(1, weight=1)

                ttk.Label(lists, text=f'{self.l["pkg_available"]} ({len(available)})').grid(
                    row=0, column=0, sticky=tk.W
                )
                ttk.Label(lists, text=f'{self.l["pkg_blocked"]} ({len(blacklisted)})').grid(
                    row=0, column=1, sticky=tk.W, padx=(10, 0)
                )

                available_frame = ttk.Frame(lists)
                blocked_frame = ttk.Frame(lists)
                available_frame.grid(row=1, column=0, sticky=tk.NSEW, pady=(4, 0))
                blocked_frame.grid(row=1, column=1, sticky=tk.NSEW, padx=(10, 0), pady=(4, 0))

                available_scroll = ttk.Scrollbar(available_frame, orient=tk.VERTICAL)
                blocked_scroll = ttk.Scrollbar(blocked_frame, orient=tk.VERTICAL)
                available_list = tk.Listbox(
                    available_frame, selectmode=tk.EXTENDED, exportselection=False,
                    yscrollcommand=available_scroll.set,
                )
                blocked_list = tk.Listbox(
                    blocked_frame, selectmode=tk.BROWSE, exportselection=False,
                    yscrollcommand=blocked_scroll.set,
                )
                available_scroll.config(command=available_list.yview)
                blocked_scroll.config(command=blocked_list.yview)
                available_scroll.pack(side=tk.RIGHT, fill=tk.Y)
                blocked_scroll.pack(side=tk.RIGHT, fill=tk.Y)
                available_list.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
                blocked_list.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

                for package, count in available:
                    available_list.insert(tk.END, f'{package}  ({count})')
                for package, count in blacklisted:
                    blocked_list.insert(tk.END, f'{package}  ({count})')

                buttons = ttk.Frame(outer)
                buttons.pack(fill=tk.X, pady=(10, 0))

                closed = {'value': False}
                timer_id = {'value': None}

                def _finish(select_all=False):
                    if closed['value']:
                        return
                    closed['value'] = True
                    if timer_id['value'] is not None:
                        try:
                            dialog.after_cancel(timer_id['value'])
                        except tk.TclError:
                            pass
                    if select_all:
                        indexes = range(len(available))
                    else:
                        indexes = available_list.curselection()
                    result['selected'] = {available[index][0] for index in indexes}
                    dialog.grab_release()
                    dialog.destroy()
                    done.set()

                def _select_all():
                    available_list.selection_set(0, tk.END)

                def _clear():
                    available_list.selection_clear(0, tk.END)

                ttk.Button(buttons, text=self.l['pkg_select_all'], command=_select_all).pack(side=tk.LEFT)
                ttk.Button(buttons, text=self.l['pkg_clear'], command=_clear).pack(side=tk.LEFT, padx=6)
                ttk.Button(buttons, text=self.l['pkg_confirm'], command=_finish).pack(side=tk.RIGHT)

                remaining = {'value': 15}

                def _tick():
                    if closed['value']:
                        return
                    countdown_var.set(f'{remaining["value"]} {self.l["pkg_countdown"]}')
                    if remaining['value'] <= 0:
                        _select_all()
                        _finish(select_all=True)
                        return
                    remaining['value'] -= 1
                    timer_id['value'] = dialog.after(1000, _tick)

                dialog.protocol('WM_DELETE_WINDOW', lambda: _finish(select_all=True))
                _tick()

            def _show_safe():
                try:
                    _show()
                except Exception as exc:
                    self._log(f'[-] 包选择窗口打开失败，自动扫描全部非黑名单包: {exc}')
                    done.set()

            self.master.after(0, _show_safe)
            done.wait()
            return result['selected']

        def _update_results(self, report, export_dir, so_analyses):
            def _do():
                self.high_var.set(f'  {self.l["high"]} {len(report.get("high_risks",[]))}')
                self.med_var.set(f'  {self.l["med"]} {len(report.get("medium_risks",[]))}')
                self.low_var.set(f'  {self.l["low"]} {len(report.get("low_risks",[]))}')
                self.so_rvar.set(f'  {self.l["so"]} {len(so_analyses)}')
                self.export_var.set(f'  {self.l["export"]} {export_dir}')
                self.open_btn.config(state=tk.NORMAL)
            if threading.current_thread() is threading.main_thread():
                _do()
            else:
                self.master.after(0, _do)

        def _browse_apk(self):
            if self.batch_var.get():
                d = filedialog.askdirectory(title="选择 Java/Android 文件目录")
                if d:
                    self.apk_var.set(d)
            else:
                exts_joined = ';'.join(f'*{e}' for e in sorted(SUPPORTED_EXTS))
                p = filedialog.askopenfilename(
                    title="",
                    filetypes=[
                        ("Java/Android files", exts_joined),
                        ("APK", "*.apk"),
                        ("XAPK", "*.xapk"),
                        ("JAR", "*.jar"),
                        ("AAR", "*.aar"),
                        ("DEX", "*.dex"),
                        ("CLASS", "*.class"),
                        ("SMALI", "*.smali"),
                        ("ZIP", "*.zip"),
                        ("All", "*.*"),
                    ],
                )
                if p:
                    self.apk_var.set(p)

        def _on_batch_toggle(self):
            """切换批量模式时更新浏览按钮行为"""
            self.apk_var.set('')

        def _auto_jadx(self):
            bd = Path(__file__).parent
            is_win = platform.system() == 'Windows'
            jadx_name = 'jadx.bat' if is_win else 'jadx'

            def ensure_exec(p):
                if not is_win and os.access(p, os.F_OK) and not os.access(p, os.X_OK):
                    try:
                        os.chmod(p, os.stat(p).st_mode | 0o111)
                    except Exception:
                        pass

            for c in [
                bd/'bin'/jadx_name,
                bd/'jadx'/'bin'/jadx_name,
                bd/jadx_name,
            ]:
                if c.exists():
                    ensure_exec(str(c))
                    self.jadx_var.set(str(c))
                    return

            for name in (['jadx.bat', 'jadx'] if is_win else ['jadx', 'jadx.bat']):
                j = shutil.which(name)
                if j:
                    self.jadx_var.set(j)
                    return
            self._log(f'[!] {self.l["jadx_not_found"]}')

        def _browse_jadx(self):
            is_win = platform.system() == 'Windows'
            if is_win:
                p = filedialog.askopenfilename(title="", filetypes=[("Executable", "*.bat;*.exe;*.sh"), ("All", "*.*")])
            else:
                p = filedialog.askopenfilename(title="", filetypes=[("Executable", "*.sh;*"), ("All", "*.*")])
            if p:
                self.jadx_var.set(p)

        def _start_analysis(self):
            if self.running:
                return
            apk = self.apk_var.get().strip()
            if not apk:
                messagebox.showwarning("", self.l["sel_apk"])
                return

            apk_paths = []
            is_batch = self.batch_var.get()
            if is_batch:
                if not os.path.isdir(apk):
                    messagebox.showerror("", f'批量模式需要目录: {apk}')
                    return
                exts_lower = {e.lower() for e in SUPPORTED_EXTS}
                apk_paths = sorted([
                    os.path.join(apk, f) for f in os.listdir(apk)
                    if os.path.isfile(os.path.join(apk, f))
                    and Path(f).suffix.lower() in exts_lower
                ])
                if not apk_paths:
                    exts_str = ', '.join(sorted(SUPPORTED_EXTS))
                    messagebox.showerror("", f'目录中无支持的文件 ({exts_str}): {apk}')
                    return
            else:
                if not os.path.exists(apk):
                    messagebox.showerror("", f'{self.l["apk_missing"]}: {apk}')
                    return
                apk_paths = [apk]

            self.running = True
            self.start_btn.config(state=tk.DISABLED, text=f'  {self.l["running"]}')
            self.log_text.delete("1.0", tk.END)
            self.progress["value"] = 0
            self.high_var.set(f'  {self.l["high"]} --')
            self.med_var.set(f'  {self.l["med"]} --')
            self.low_var.set(f'  {self.l["low"]} --')
            self.so_rvar.set(f'  {self.l["so"]} --')
            self.export_var.set(f'  {self.l["export"]} --')
            self.open_btn.config(state=tk.DISABLED)

            def _run():
                try:
                    batch_start_time = time.perf_counter()
                    total = len(apk_paths)
                    last_export_dir = None
                    last_report = None
                    last_so = []
                    for i, apk_path in enumerate(apk_paths):
                        if total > 1:
                            self._log(f'\n{"="*50}')
                            self._log(f'[{i+1}/{total}] {os.path.basename(apk_path)}')
                            self._log(f'{"="*50}')
                        self.analyzer = APKAnalyzer(
                            apk_path=apk_path, output_dir="export_for_ai",
                            jadx_path=self.jadx_var.get().strip() or None,
                            decompiler=self.decomp_cb.get() or "auto",
                            cfr_path=None,
                            enable_smali=self.smali_var.get(),
                            enable_scan=self.scan_var.get(),
                            enable_so=self.so_var.get(),
                            progress_callback=self._progress, log_callback=self._log,
                            packer_confirm_callback=self._confirm_packer_continue,
                            package_select_callback=self._select_packages,
                        )
                        last_report = self.analyzer.run()
                        last_export_dir = self.analyzer.export_dir
                        last_so = self.analyzer.so_analyses
                    self._update_results(last_report, last_export_dir, last_so)
                    elapsed = _format_duration(time.perf_counter() - batch_start_time)
                    self._log(f'\n[+] {self.l["done"]} Total time: {elapsed}')
                except AnalysisStopped as e:
                    self._log(f'\n[-] {e}')
                except Exception as e:
                    self._log(f'\n[-] {self.l["fail"]}: {e}')
                    import traceback
                    self._log(traceback.format_exc())
                finally:
                    self.master.after(0, self._analysis_done)

            self.analysis_thread = threading.Thread(target=_run, daemon=True)
            self.analysis_thread.start()

        def _analysis_done(self):
            self.running = False
            self.start_btn.config(state=tk.NORMAL, text=self.l["start"])

        def _open_output(self):
            if self.analyzer and os.path.exists(self.analyzer.export_dir):
                d = self.analyzer.export_dir
                if platform.system() == "Windows":
                    os.startfile(d)
                elif platform.system() == "Darwin":
                    subprocess.run(["open", d])
                else:
                    subprocess.run(["xdg-open", d])

    if HAS_TTKB:
        root = ttk.Window(themename="darkly")
    else:
        root = tk.Tk()
    AnalysisGUI(root)
    root.mainloop()


# ──────────────────────────────────────────────
# 入口
# ──────────────────────────────────────────────

def _check_deps():
    """检查可选依赖，打印安装建议"""
    missing = []
    try:
        import ttkbootstrap; _ = ttkbootstrap
    except Exception:
        missing.append(('ttkbootstrap', 'GUI 主题美化', 'pip install ttkbootstrap'))

    if missing:
        print(f'[i] 可选依赖检测:')
        for name, desc, cmd in missing:
            print(f'    {cmd:35s} # {desc}')
        print()

def main():
    """入口: 默认 GUI，传参走 CLI"""
    _check_deps()
    if len(sys.argv) == 1:
        # 无参数 → GUI
        run_gui()
    else:
        # 有参数 → CLI
        jadx_example = './bin/jadx.bat' if platform.system() == 'Windows' else './bin/jadx'
        exts_help = ', '.join(sorted(SUPPORTED_EXTS))
        parser = argparse.ArgumentParser(
            description='JADX AI Analyzer — Java/Android 逆向辅助工具',
            formatter_class=argparse.RawDescriptionHelpFormatter,
            epilog=textwrap.dedent(f'''\
                示例:
                  %(prog)s target.apk                    # CLI 模式 (支持 {exts_help})
                  %(prog)s target.apk --no-scan           # 仅逆向导出，不做安全扫描
                  %(prog)s apk/ --batch                   # 批量分析目录下所有文件
                  %(prog)s target.jar --jadx {jadx_example} --no-so  # 指定 JADX，跳过 SO
                  %(prog)s target.jar --decompiler cfr --no-so # JAR 用 CFR 反编译 (更快)
                  %(prog)s target.jar --decompiler jadx      # 强制用 JADX 反编译 JAR
                  %(prog)s                               # 启动 GUI
            '''),
        )
        parser.add_argument('apk', nargs='?',
                            help=f'Java/Android 文件路径 — 支持 {exts_help} (或 --batch 目录)')
        parser.add_argument('-o', '--output', default='export_for_ai',
                            help='输出目录 (默认: export_for_ai)')
        parser.add_argument('--jadx', default=None,
                            help='指定 JADX 可执行文件路径')
        parser.add_argument('--cfr', default=None,
                            help='指定 cfr.jar 完整路径 (默认自动查找 bin/cfr.jar)')
        parser.add_argument('--decompiler', default='auto', choices=DECOMPILER_CHOICES,
                            help='反编译器策略: auto(默认, jar/class 优先 CFR 退 JADX)/cfr(强制 CFR)/jadx(始终 JADX)')
        parser.add_argument('--batch', action='store_true',
                            help='批量模式: 目录, 分析所有 .apk/.xapk/.jar/.aar/.dex/.class/.zip/.smali 文件')
        parser.add_argument('--no-smali', action='store_true',
                            help='跳过 Smali 导出 (仅 APK 有效)')
        parser.add_argument('--no-scan', action='store_true',
                            help='跳过安全扫描，只做逆向导出')
        parser.add_argument('--no-so', action='store_true',
                            help='跳过 SO 调用链分析')

        args = parser.parse_args()
        if not args.apk:
            parser.print_help()
            sys.exit(1)
        run_cli(args)


if __name__ == '__main__':
    main()
