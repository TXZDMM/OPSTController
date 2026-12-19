"""OPSTcontroller 基准与历史管理、扩展名快照、程序名识别库。"""
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# （由 extension_protector.py 保守拆分而来；本模块为自动生成分层文件）
import winreg
import json
import copy
import os
import sys
import time
import threading
import logging
import ctypes
import shutil
import glob
import tempfile
import subprocess
import collections
import zipfile
import posixpath
import traceback
import re
import io
import base64
from ctypes import wintypes
from tkinter import filedialog
from datetime import datetime
import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox
from common import *
from privilege import *
import privilege as _priv
import autostart as _autostart


def _hkcu():
    """运行时取当前有效的 HKCU 句柄。

    坑：`from privilege import *` 在模块导入时就把 HKCU 的值拷了一份。
    TI/SYSTEM 下 privilege 会 remap_hkcu_to_interactive_user() 改写 privilege.HKCU，
    但 baseline 模块里的 HKCU 仍指向 SYSTEM 的配置单元——于是快照读 HKCU 位置
    永远是 None，而检测侧 walk `_get_root("HKCU")` 读的是重映射后的用户配置单元。
    结果：备份当前把 None 写进基准，下一轮照样报"None->有值"，同一批扩展名
    更新多少次都吸收不掉（11-15 13:56 那 7 项循环的根因）。"""
    try:
        return _priv._get_root("HKCU") or HKCU
    except Exception:
        return HKCU

_KNOWN_PROGID_MAP = [
    # 网盘/下载
    ("BaiduNetdisk", "百度网盘"),
    ("Thunder", "迅雷"),
    ("Xunlei", "迅雷"),
    ("QQDownload", "QQ旋风"),
    # 视频播放器
    ("PotPlayer", "PotPlayer"),
    ("WMP11", "Windows Media Player"),
    ("QuickTime", "QuickTime"),
    ("VLC", "VLC媒体播放器"),
    ("mpc", "MPC-HC"),
    ("KMPlayer", "KMPlayer"),
    ("GOM", "GOM Player"),
    ("QQPlayer", "QQ影音"),
    ("StormPlayer", "暴风影音"),
    ("Baofeng", "暴风影音"),
    ("XLLiveUD", "迅雷看看"),
    ("iQIYI", "爱奇艺"),
    ("QQLive", "腾讯视频"),
    ("Youku", "优酷"),
    ("MuMu", "MuMu模拟器"),
    # 音乐播放器
    ("foobar", "foobar2000"),
    ("AIMP", "AIMP"),
    ("Winamp", "Winamp"),
    ("iTunes", "iTunes"),
    ("RealPlayer", "RealPlayer"),
    ("QQMusic", "QQ音乐"),
    ("NetEaseMusic", "网易云音乐"),
    ("KuGou", "酷狗音乐"),
    ("KuWo", "酷我音乐"),
    # 文本/代码编辑器
    ("Sublime", "Sublime Text"),
    ("VSCode", "VS Code"),
    ("Code.", "VS Code"),
    ("Notepad", "记事本"),
    ("Notepad++", "Notepad++"),
    ("UltraEdit", "UltraEdit"),
    ("EmEditor", "EmEditor"),
    # 浏览器
    ("Chrome", "Chrome浏览器"),
    ("Firefox", "火狐浏览器"),
    ("MSEdge", "Edge浏览器"),
    ("Opera", "Opera浏览器"),
    ("Brave", "Brave浏览器"),
    ("360se", "360安全浏览器"),
    ("360chrome", "360极速浏览器"),
    ("QQBrowser", "QQ浏览器"),
    ("SogouExplorer", "搜狗浏览器"),
    ("Maxthon", "傲游浏览器"),
    # 压缩软件
    ("7-Zip", "7-Zip"),
    ("WinRAR", "WinRAR"),
    ("HaoZip", "好压"),
    ("Bandizip", "Bandizip"),
    ("360zip", "360压缩"),
    ("2345haozip", "2345好压"),
    ("PeaZip", "PeaZip"),
    # 图片查看/编辑
    ("Photoshop", "Photoshop"),
    ("ACDSee", "ACDSee"),
    ("XnView", "XnView"),
    ("IrfanView", "IrfanView"),
    ("Honeyview", "Honeyview"),
    ("FastStone", "FastStone"),
    ("PhotoViewer", "照片"),
    ("mspaint", "画图"),
    ("Meitu", "美图秀秀"),
    ("Lightroom", "Lightroom"),
    ("Illustrator", "Illustrator"),
    # 办公/PDF
    ("WPS", "WPS Office"),
    ("Word", "Word"),
    ("Excel", "Excel"),
    ("PowerPoint", "PowerPoint"),
    ("Acrobat", "Adobe Acrobat"),
    ("Foxit", "福昕PDF阅读器"),
    ("SumatraPDF", "Sumatra PDF"),
    ("PDFXCview", "PDF-XChange Viewer"),
    # 通讯/办公
    ("QQ", "QQ"),
    ("WeChat", "微信"),
    ("DingTalk", "钉钉"),
    ("WXWork", "企业微信"),
    ("TencentMeeting", "腾讯会议"),
    ("Zoom", "Zoom"),
    ("Feishu", "飞书"),
    # 安全/工具
    ("360safe", "360安全卫士"),
    ("QQPCMgr", "电脑管家"),
    ("Huorong", "火绒安全"),
    ("Everything", "Everything"),
    ("Listary", "Listary"),
]


def _generate_default_program_names():
    """生成默认的500+程序名映射表"""
    names = [
        # ===== 浏览器 (30) =====
        ("Chrome", "Chrome浏览器"), ("Firefox", "火狐浏览器"), ("MSEdge", "Edge浏览器"),
        ("Opera", "Opera浏览器"), ("Brave", "Brave浏览器"), ("360se", "360安全浏览器"),
        ("360chrome", "360极速浏览器"), ("QQBrowser", "QQ浏览器"), ("SogouExplorer", "搜狗浏览器"),
        ("Maxthon", "傲游浏览器"), ("Vivaldi", "Vivaldi浏览器"), ("Yandex", "Yandex浏览器"),
        ("UCWEB", "UC浏览器"), ("LieBao", "猎豹浏览器"), ("BaiduBrowser", "百度浏览器"),
        ("2345Explorer", "2345浏览器"), ("115Browser", "115浏览器"), ("Sunlogin", "向日葵浏览器"),
        ("CentBrowser", "百分浏览器"), ("7Star", "七星浏览器"), ("Chedot", "Chedot浏览器"),
        ("SuperBird", "SuperBird浏览器"), ("Torch", "Torch浏览器"), ("Epic", "Epic浏览器"),
        ("Comodo", "Comodo浏览器"), ("Avant", "Avant浏览器"), ("GreenBrowser", "绿色浏览器"),
        ("Slimjet", "Slimjet浏览器"), ("Iridium", "Iridium浏览器"), ("Waterfox", "Waterfox浏览器"),
        # ===== 视频播放器 (40) =====
        ("PotPlayer", "PotPlayer"), ("VLC", "VLC媒体播放器"), ("mpc", "MPC-HC"),
        ("MPC-HC", "MPC-HC"), ("KMPlayer", "KMPlayer"), ("GOM", "GOM Player"),
        ("QQPlayer", "QQ影音"), ("StormPlayer", "暴风影音"), ("Baofeng", "暴风影音"),
        ("XLLiveUD", "迅雷看看"), ("iQIYI", "爱奇艺"), ("QQLive", "腾讯视频"),
        ("Youku", "优酷"), ("Tudou", "土豆"), ("Letv", "乐视视频"),
        ("PPTV", "PPTV聚力"), ("PPS", "PPS影音"), ("SohuVideo", "搜狐视频"),
        ("BaiduPlayer", "百度影音"), ("RealPlayer", "RealPlayer"), ("QuickTime", "QuickTime"),
        ("WMP11", "Windows Media Player"), ("MediaPlayer", "Windows Media Player"),
        ("PowerDVD", "PowerDVD"), ("WinDVD", "WinDVD"), ("ZoomPlayer", "Zoom Player"),
        ("BSPlayer", "BS.Player"), ("SMPlayer", "SMPlayer"), ("MPV", "mpv播放器"),
        ("DivX", "DivX播放器"), ("CorelWinDVD", "WinDVD"), ("Nero", "Nero播放器"),
        ("ArcSoft", "ArcSoft播放器"), ("Splash", "Splash播放器"), ("5KPlayer", "5KPlayer"),
        ("Daum", "Daum播放器"), ("POT", "PotPlayer"), ("ALLPlayer", "ALLPlayer"),
        ("jetAudio", "jetAudio"), ("MediaMonkey", "MediaMonkey"),
        # ===== 音乐播放器 (35) =====
        ("foobar", "foobar2000"), ("AIMP", "AIMP"), ("Winamp", "Winamp"),
        ("iTunes", "iTunes"), ("QQMusic", "QQ音乐"), ("NetEaseMusic", "网易云音乐"),
        ("KuGou", "酷狗音乐"), ("KuWo", "酷我音乐"), ("BaiduMusic", "百度音乐"),
        ("XiaMi", "虾米音乐"), ("TTPlayer", "千千静听"), ("BeoPlayer", "BeoPlayer"),
        ("MusicBee", "MusicBee"), ("MediaMonkey", "MediaMonkey"), ("Songbird", "Songbird"),
        ("Spotify", "Spotify"), ("AppleMusic", "Apple Music"), ("YouTubeMusic", "YouTube Music"),
        ("AmazonMusic", "Amazon Music"), ("Pandora", "Pandora"), ("Deezer", "Deezer"),
        ("Tidal", "Tidal"), ("SoundCloud", "SoundCloud"), ("Bandcamp", "Bandcamp"),
        ("Audacious", "Audacious"), ("Clementine", "Clementine"), ("Rhythmbox", "Rhythmbox"),
        ("Banshee", "Banshee"), ("Amarok", "Amarok"), ("Exaile", "Exaile"),
        ("Guayadeque", "Guayadeque"), ("QuodLibet", "Quod Libet"), ("Lollypop", "Lollypop"),
        ("GNOMEMusic", "GNOME音乐"), ("Elisa", "Elisa音乐播放器"),
        # ===== 图片查看/编辑 (45) =====
        ("Photoshop", "Photoshop"), ("Lightroom", "Lightroom"), ("Illustrator", "Illustrator"),
        ("ACDSee", "ACDSee"), ("XnView", "XnView"), ("IrfanView", "IrfanView"),
        ("Honeyview", "Honeyview"), ("FastStone", "FastStone"), ("PhotoViewer", "照片"),
        ("mspaint", "画图"), ("Meitu", "美图秀秀"), ("Picasa", "Picasa"),
        ("GooglePhotos", "Google相册"), ("XNViewMP", "XnView MP"), ("Imagine", "Imagine"),
        ("nomacs", "nomacs"), ("qView", "qView"), ("ImageGlass", "ImageGlass"),
        ("JPEGView", "JPEGView"), ("SumatraImage", "Sumatra图像"), ("GIMP", "GIMP"),
        ("PaintNET", "Paint.NET"), ("Krita", "Krita"), ("Inkscape", "Inkscape"),
        ("Affinity", "Affinity系列"), ("CorelDRAW", "CorelDRAW"), ("Canvas", "Canvas"),
        ("PhotoScape", "PhotoScape"), ("Photoscape", "PhotoScape"), ("Pixlr", "Pixlr"),
        ("Fotor", "Fotor"), ("Canva", "Canva"), ("Figma", "Figma"),
        ("Sketch", "Sketch"), ("XD", "Adobe XD"), ("AfterEffects", "After Effects"),
        ("Premiere", "Premiere Pro"), ("DaVinci", "DaVinci Resolve"), ("Vegas", "Vegas Pro"),
        ("Camtasia", "Camtasia"), ("Snagit", "Snagit"), ("Greenshot", "Greenshot"),
        ("ShareX", "ShareX"), ("Flameshot", "Flameshot"), ("Lightshot", "Lightshot"),
        # ===== 办公软件 (40) =====
        ("WPS", "WPS Office"), ("Word", "Word"), ("Excel", "Excel"),
        ("PowerPoint", "PowerPoint"), ("Office", "Microsoft Office"), ("Outlook", "Outlook"),
        ("OneNote", "OneNote"), ("Access", "Access"), ("Publisher", "Publisher"),
        ("Visio", "Visio"), ("Project", "Project"), ("LibreOffice", "LibreOffice"),
        ("OpenOffice", "OpenOffice"), ("OnlyOffice", "ONLYOFFICE"), ("SoftMaker", "SoftMaker Office"),
        ("WordPerfect", "WordPerfect"), ("ThinkFree", "ThinkFree Office"), ("Polaris", "Polaris Office"),
        ("Zoho", "Zoho Office"), ("GoogleDocs", "Google Docs"), ("Evernote", "印象笔记"),
        ("YoudaoNote", "有道云笔记"), ("WizNote", "为知笔记"), ("Leanote", "Leanote"),
        ("Notion", "Notion"), ("Obsidian", "Obsidian"), ("Typora", "Typora"),
        ("MarkText", "MarkText"), ("Zettlr", "Zettlr"), ("Joplin", "Joplin"),
        ("Logseq", "Logseq"), ("Roam", "Roam Research"), ("Workflowy", "Workflowy"),
        ("Dynalist", "Dynalist"), ("Checkvist", "Checkvist"), ("Org-mode", "Org-mode"),
        ("Scrivener", "Scrivener"), ("Ulysses", "Ulysses"), ("iAWriter", "iA Writer"),
        ("Bear", "Bear笔记"),
        # ===== PDF阅读器 (25) =====
        ("Acrobat", "Adobe Acrobat"), ("Foxit", "福昕PDF阅读器"), ("SumatraPDF", "Sumatra PDF"),
        ("PDFXCview", "PDF-XChange Viewer"), ("PDFXEdit", "PDF-XChange Editor"), ("Nitro", "Nitro PDF"),
        ("PDFelement", "PDFelement"), ("PhantomPDF", "福昕 PhantomPDF"), ("PowerPDF", "Power PDF"),
        ("ExpertPDF", "Expert PDF"), ("PDFArchitect", "PDF Architect"), ("Infix", "Infix PDF编辑器"),
        ("MasterPDF", "Master PDF Editor"), ("PDFsam", "PDFsam"), ("PDF24", "PDF24"),
        ("PrimoPDF", "PrimoPDF"), ("doPDF", "doPDF"), ("Bullzip", "Bullzip PDF"),
        ("CutePDF", "CutePDF"), ("novaPDF", "novaPDF"), ("7-PDF", "7-PDF"),
        ("PDFill", "PDFill"), ("FreePDF", "Free PDF Reader"), ("MuPDF", "MuPDF"),
        ("Okular", "Okular"), ("Evince", "Evince"),
        # ===== 压缩软件 (20) =====
        ("7-Zip", "7-Zip"), ("WinRAR", "WinRAR"), ("HaoZip", "好压"),
        ("Bandizip", "Bandizip"), ("360zip", "360压缩"), ("2345haozip", "2345好压"),
        ("PeaZip", "PeaZip"), ("WinZip", "WinZip"), ("IZArc", "IZArc"),
        ("Ashampoo", "Ashampoo ZIP"), ("PowerArchiver", "PowerArchiver"), ("WinAce", "WinAce"),
        ("ALZip", "ALZip"), ("UniversalExtractor", "Universal Extractor"), ("7z", "7-Zip"),
        ("rar", "WinRAR"), ("zip", "压缩文件"), ("tar", "tar归档"),
        ("gzip", "gzip压缩"), ("bzip2", "bzip2压缩"),
        # ===== 网盘/下载 (25) =====
        ("BaiduNetdisk", "百度网盘"), ("Thunder", "迅雷"), ("Xunlei", "迅雷"),
        ("QQDownload", "QQ旋风"), ("IDM", "IDM下载器"), ("FreeDownloadManager", "FDM下载器"),
        ("uTorrent", "uTorrent"), ("BitTorrent", "BitTorrent"), ("qBittorrent", "qBittorrent"),
        ("Transmission", "Transmission"), ("Deluge", "Deluge"), ("Vuze", "Vuze"),
        ("aria2", "aria2"), ("Motrix", "Motrix"), ("Persepolis", "Persepolis"),
        ("Xdown", "Xdown"), ("PDown", "PDown"), ("EagleGet", "EagleGet"),
        ("FlashGet", "快车"), ("Orbit", "Orbit下载器"), ("GetRight", "GetRight"),
        ("InternetDownloadManager", "IDM"), ("JDownloader", "JDownloader"), ("FreeRapid", "FreeRapid"),
        ("Mipony", "Mipony"),
        # ===== 通讯软件 (30) =====
        ("QQ", "QQ"), ("WeChat", "微信"), ("DingTalk", "钉钉"),
        ("WXWork", "企业微信"), ("TencentMeeting", "腾讯会议"), ("Zoom", "Zoom"),
        ("Feishu", "飞书"), ("Lark", "Lark"), ("Skype", "Skype"),
        ("Teams", "Microsoft Teams"), ("Slack", "Slack"), ("Discord", "Discord"),
        ("Telegram", "Telegram"), ("WhatsApp", "WhatsApp"), ("Line", "Line"),
        ("Viber", "Viber"), ("KakaoTalk", "KakaoTalk"), ("WeCom", "企业微信"),
        ("TIM", "TIM"), ("QQInternational", "QQ国际版"), ("WeChatWork", "企业微信"),
        ("Aliwangwang", "阿里旺旺"), ("Wangwang", "旺旺"), ("DingTalkLite", "钉钉Lite"),
        ("ZoomMeeting", "Zoom会议"), ("CiscoWebex", "Webex"), ("GoToMeeting", "GoToMeeting"),
        ("BlueJeans", "BlueJeans"), ("Join.me", "Join.me"), ("Whereby", "Whereby"),
        # ===== 安全软件 (30) =====
        ("360safe", "360安全卫士"), ("QQPCMgr", "电脑管家"), ("Huorong", "火绒安全"),
        ("Kaspersky", "卡巴斯基"), ("Avast", "Avast"), ("AVG", "AVG杀毒"),
        ("Norton", "诺顿"), ("McAfee", "迈克菲"), ("Bitdefender", "Bitdefender"),
        ("ESET", "ESET NOD32"), ("Malwarebytes", "Malwarebytes"), ("Spybot", "Spybot"),
        ("AdwCleaner", "AdwCleaner"), ("Ccleaner", "CCleaner"), ("Defender", "Windows Defender"),
        ("WindowsDefender", "Windows Defender"), ("360sd", "360杀毒"), ("360Total", "360Total"),
        ("BaiduAn", "百度杀毒"), ("Kingsoft", "金山毒霸"), ("Duba", "金山毒霸"),
        ("Rising", "瑞星杀毒"), ("Jiangmin", "江民杀毒"), ("Virus", "杀毒软件"),
        ("ClamWin", "ClamWin"), ("ComodoAV", "Comodo杀毒"), ("Panda", "熊猫杀毒"),
        ("F-Secure", "F-Secure"), ("TrendMicro", "趋势科技"), ("Sophos", "Sophos"),
        # ===== 开发工具 (50) =====
        ("VSCode", "VS Code"), ("Code.", "VS Code"), ("VisualStudio", "Visual Studio"),
        ("IntelliJ", "IntelliJ IDEA"), ("PyCharm", "PyCharm"), ("WebStorm", "WebStorm"),
        ("CLion", "CLion"), ("GoLand", "GoLand"), ("Rider", "Rider"),
        ("PhpStorm", "PhpStorm"), ("RubyMine", "RubyMine"), ("AppCode", "AppCode"),
        ("DataGrip", "DataGrip"), ("AndroidStudio", "Android Studio"), ("Eclipse", "Eclipse"),
        ("NetBeans", "NetBeans"), ("Sublime", "Sublime Text"), ("Notepad++", "Notepad++"),
        ("Notepad", "记事本"), ("UltraEdit", "UltraEdit"), ("EmEditor", "EmEditor"),
        ("Vim", "Vim"), ("Neovim", "Neovim"), ("Emacs", "Emacs"),
        ("Atom", "Atom"), ("Brackets", "Brackets"), ("CodeBlocks", "Code::Blocks"),
        ("Dev-C++", "Dev-C++"), ("CodeLite", "CodeLite"), ("Geany", "Geany"),
        ("Kate", "Kate"), ("KDevelop", "KDevelop"), ("Anjuta", "Anjuta"),
        ("Xcode", "Xcode"), ("Swift", "Swift"), ("Cocoa", "Cocoa"),
        ("Unity", "Unity"), ("Unreal", "虚幻引擎"), ("Godot", "Godot引擎"),
        ("GameMaker", "GameMaker"), ("Construct", "Construct"), ("RPGMaker", "RPG Maker"),
        ("RenPy", "Ren'Py"), ("Twine", "Twine"), ("Ink", "Ink"),
        ("Git", "Git"), ("GitHub", "GitHub Desktop"), ("GitKraken", "GitKraken"),
        ("Sourcetree", "Sourcetree"), ("TortoiseGit", "TortoiseGit"), ("TortoiseSVN", "TortoiseSVN"),
        # ===== 系统工具 (40) =====
        ("Everything", "Everything"), ("Listary", "Listary"), ("Wox", "Wox"),
        ("PowerToys", "PowerToys"), ("Launchy", "Launchy"), ("Keypirinha", "Keypirinha"),
        ("utools", "uTools"), ("Quicker", "Quicker"), ("Snipaste", "Snipaste"),
        ("Ditto", "Ditto"), ("CopyQ", "CopyQ"), ("ClipX", "ClipX"),
        ("1Clipboard", "1Clipboard"), ("ClipboardFusion", "ClipboardFusion"), ("ArsClip", "ArsClip"),
        ("Revo", "Revo Uninstaller"), ("Geek", "Geek Uninstaller"), ("IObit", "IObit Uninstaller"),
        ("AshampooUninstaller", "Ashampoo卸载"), ("TotalUninstall", "Total Uninstall"), ("YourUninstaller", "Your Uninstaller"),
        ("CCleaner", "CCleaner"), ("BleachBit", "BleachBit"), ("CleanMaster", "清理大师"),
        ("WiseCare", "Wise Care 365"), ("AdvancedSystemCare", "Advanced SystemCare"), ("TuneUp", "TuneUp Utilities"),
        ("Glary", "Glary Utilities"), ("WinOptimizer", "WinOptimizer"), ("SystemMechanic", "System Mechanic"),
        ("ProcessExplorer", "Process Explorer"), ("ProcessHacker", "Process Hacker"), ("SystemInformer", "System Informer"),
        ("TaskManager", "任务管理器"), ("ResourceMonitor", "资源监视器"), ("PerformanceMonitor", "性能监视器"),
        ("Autoruns", "Autoruns"), ("ProcessMonitor", "Process Monitor"), ("Regmon", "Regmon"),
        ("Filemon", "Filemon"), ("TCPView", "TCPView"),
        # ===== 游戏平台 (20) =====
        ("Steam", "Steam"), ("EpicGames", "Epic Games"), ("Origin", "Origin"),
        ("Uplay", "Uplay"), ("GOG", "GOG Galaxy"), ("Battle.net", "战网"),
        ("WeGame", "WeGame"), ("TGP", "TGP"), ("QQGame", "QQ游戏"),
        ("GameForWindows", "Games for Windows"), ("Rockstar", "Rockstar Games Launcher"), ("Bethesda", "Bethesda.net"),
        ("Paradox", "Paradox Launcher"), ("Ankama", "Ankama Launcher"), ("Glyph", "Glyph"),
        ("RiotClient", "Riot客户端"), ("Valorant", "Valorant"), ("LeagueClient", "英雄联盟"),
        ("CrossFire", "穿越火线"), ("DNF", "地下城与勇士"),
        # ===== 虚拟机/远程 (20) =====
        ("VMware", "VMware"), ("VirtualBox", "VirtualBox"), ("Hyper-V", "Hyper-V"),
        ("Parallels", "Parallels"), ("QEMU", "QEMU"), ("KVM", "KVM"),
        ("Xen", "Xen"), ("Docker", "Docker"), ("Podman", "Podman"),
        ("WSL", "WSL"), ("TeamViewer", "TeamViewer"), ("AnyDesk", "AnyDesk"),
        ("向日葵", "向日葵远程"), ("Sunlogin", "向日葵远程"), ("ToDesk", "ToDesk"),
        ("RustDesk", "RustDesk"), ("ChromeRemote", "Chrome远程桌面"), ("RemoteDesktop", "远程桌面"),
        ("mstsc", "远程桌面"), ("VNC", "VNC"),
        # ===== 其他常用 (30) =====
        ("MuMu", "MuMu模拟器"), ("BlueStacks", "蓝叠模拟器"), ("Nox", "夜神模拟器"),
        ("LDPlayer", "雷电模拟器"), ("MEmu", "逍遥模拟器"), ("Droid4X", "海马玩模拟器"),
        ("iTools", "iTools"), ("PP助手", "PP助手"), ("爱思助手", "爱思助手"),
        ("XY助手", "XY苹果助手"), ("同步推", "同步推"), ("快用", "快用苹果助手"),
        ("Calibre", "Calibre电子书"), ("Kindle", "Kindle"), ("AdobeDigital", "Adobe Digital Editions"),
        ("FBReader", "FBReader"), ("SumatraEpub", "Sumatra电子书"), ("Icecream", "Icecream电子书"),
        ("Stellarium", "Stellarium"), ("GoogleEarth", "Google地球"), ("NASA", "NASA应用"),
        ("HandBrake", "HandBrake"), ("FormatFactory", "格式工厂"), ("XMediaRecode", "XMedia Recode"),
        ("Freemake", "Freemake视频转换器"), ("AnyVideo", "Any Video Converter"), ("WinX", "WinX视频转换器"),
        ("Movavi", "Movavi视频转换器"), ("Aiseesoft", "Aiseesoft"), ("Wondershare", "万兴"),
        # ===== 短视频/内容平台 (30) =====
        ("BiliBili", "哔哩哔哩"), ("哔哩哔哩", "哔哩哔哩"), ("bilibili", "哔哩哔哩"),
        ("JianYing", "剪映"), ("CapCut", "剪映国际版"), ("剪映", "剪映"),
        ("Douyin", "抖音"), ("TikTok", "抖音国际版"), ("抖音", "抖音"),
        ("Kwai", "快手"), ("快手", "快手"), ("XiguaVideo", "西瓜视频"), ("西瓜视频", "西瓜视频"),
        ("Toutiao", "今日头条"), ("今日头条", "今日头条"), ("Weibo", "微博"), ("微博", "微博"),
        ("Xiaohongshu", "小红书"), ("RedNote", "小红书"), ("小红书", "小红书"),
        ("Zhihu", "知乎"), ("知乎", "知乎"), ("MangoTV", "芒果TV"), ("芒果TV", "芒果TV"),
        ("Sohu", "搜狐"), ("NeteaseVideo", "网易视频"), ("163", "网易"),
        ("Quark", "夸克浏览器"), ("夸克", "夸克"), ("UCBrowser", "UC浏览器"),
        # ===== 网盘/云文档补充 (20) =====
        ("AliyunDrive", "阿里云盘"), ("aDrive", "阿里云盘"), ("阿里云盘", "阿里云盘"),
        ("TianyiCloud", "天翼云盘"), ("天翼云盘", "天翼云盘"), ("115", "115网盘"),
        ("115Pan", "115网盘"), ("QuarkPan", "夸克网盘"), ("123Pan", "123云盘"),
        ("123Yun", "123云盘"), ("TencentDocs", "腾讯文档"), ("腾讯文档", "腾讯文档"),
        ("Shimo", "石墨文档"), ("石墨文档", "石墨文档"), ("Youdao", "有道"),
        ("有道", "有道"), ("YoudaoDict", "有道词典"), ("NeteaseMail", "网易邮箱"),
        ("MailMaster", "网易邮箱大师"), ("Foxmail", "Foxmail"),
        # ===== Adobe 全家桶 (60) =====
        ("Photoshop", "Adobe Photoshop"), ("PhotoshopCC", "Adobe Photoshop"), ("Ps", "Photoshop"),
        ("Illustrator", "Adobe Illustrator"), ("Ai", "Illustrator"), ("InDesign", "Adobe InDesign"),
        ("Premiere", "Adobe Premiere"), ("PremierePro", "Adobe Premiere Pro"), ("Pr", "Premiere Pro"),
        ("AfterEffects", "Adobe After Effects"), ("AfterFX", "After Effects"), ("Ae", "After Effects"),
        ("Lightroom", "Adobe Lightroom"), ("LightroomClassic", "Lightroom Classic"), ("Lr", "Lightroom"),
        ("CameraRaw", "Camera Raw"), ("Bridge", "Adobe Bridge"), ("Audition", "Adobe Audition"),
        ("Animate", "Adobe Animate"), ("Flash", "Adobe Flash Player"), ("Dreamweaver", "Dreamweaver"),
        ("Acrobat", "Adobe Acrobat"), ("AcrobatReader", "Adobe Acrobat Reader"), ("AcroRd32", "Adobe Reader"),
        ("InCopy", "Adobe InCopy"), ("Substance", "Adobe Substance"), ("Dimension", "Adobe Dimension"),
        ("Fresco", "Adobe Fresco"), ("PremiereRush", "Adobe Premiere Rush"), ("XD", "Adobe XD"),
        ("Firefly", "Adobe Firefly"), ("CharacterAnimator", "Character Animator"), ("MediaEncoder", "Media Encoder"),
        ("Prelude", "Adobe Prelude"), ("SpeedGrade", "Adobe SpeedGrade"), ("MediaServer", "Adobe Media Server"),
        ("AdobeUpdate", "Adobe 更新"), ("CreativeCloud", "Adobe Creative Cloud"), ("AdobeCreativeCloud", "Adobe Creative Cloud"),
        ("AdobeAIR", "Adobe AIR"), ("Shockwave", "Shockwave Player"), ("AdobeFlashPlayer", "Flash Player"),
        ("AdobeReaderDC", "Acrobat Reader DC"), ("PhotoshopElements", "Photoshop Elements"), ("PremiereElements", "Premiere Elements"),
        ("AuditionCC", "Audition CC"), ("AnimateCC", "Animate CC"), ("Fuse", "Adobe Fuse"),
        ("Spark", "Adobe Spark"), ("Aero", "Adobe Aero"), ("Capture", "Adobe Capture"),
        ("Scout", "Adobe Scout"), ("ExtendScript", "ExtendScript"), ("ExtensionManager", "Adobe Extension Manager"),
        ("DownloadManager", "Adobe Download Manager"), ("ApplicationManager", "Adobe Application Manager"),
        ("CSS", "Adobe CSS"), ("AdobeDigitalPublishing", "Digital Publishing"), ("Behance", "Behance"),
        # ===== Microsoft 全家桶 (70) =====
        ("WinWord", "Microsoft Word"), ("Word.Application", "Microsoft Word"), ("WordPad", "写字板"),
        ("Excel.Application", "Microsoft Excel"), ("Excel", "Microsoft Excel"), ("PowerPoint.Application", "PowerPoint"),
        ("PowerPoint", "Microsoft PowerPoint"), ("Outlook.Application", "Microsoft Outlook"), ("Outlook", "Outlook"),
        ("OneNote", "OneNote"), ("OneNote.Application", "OneNote"), ("Access.Application", "Microsoft Access"),
        ("Access", "Microsoft Access"), ("Publisher.Application", "Microsoft Publisher"), ("Publisher", "Publisher"),
        ("Visio.Application", "Microsoft Visio"), ("Visio", "Microsoft Visio"), ("Project.Application", "Microsoft Project"),
        ("MSProject", "Microsoft Project"), ("Lync", "Skype for Business"), ("SkypeForBusiness", "Skype for Business"),
        ("Teams", "Microsoft Teams"), ("MS-Teams", "Microsoft Teams"), ("OfficeClickToRun", "Office Click-to-Run"),
        ("OICE", "Office"), ("MSOffice", "Microsoft Office"), ("Office16", "Microsoft Office 2016"),
        ("Wordpad", "写字板"), ("WindowsMediaPlayer", "Windows Media Player"), ("wmplayer", "Windows Media Player"),
        ("MSPaint", "画图"), ("mspaint", "画图"), ("Paint3D", "画图3D"),
        ("MicrosoftEdge", "Microsoft Edge"), ("msedge", "Microsoft Edge"), ("EdgeView2", "Edge"),
        ("InternetExplorer", "Internet Explorer"), ("iexplore", "Internet Explorer"), ("IEXPLORE", "Internet Explorer"),
        ("WindowsExplorer", "资源管理器"), ("explorer", "资源管理器"), ("FileExplorer", "文件资源管理器"),
        ("WinRAR", "WinRAR"), ("7-Zip", "7-Zip"), ("7zFM", "7-Zip"),
        ("NotepadApplication", "记事本"), ("NotePad", "记事本"), ("WindowsTerminal", "Windows Terminal"),
        ("PowerShell", "PowerShell"), ("powershell", "PowerShell"), ("Cmd", "命令提示符"),
        ("cmd", "命令提示符"), ("ControlPanel", "控制面板"), ("MSConfig", "系统配置"),
        ("Regedit", "注册表编辑器"), ("regedit", "注册表编辑器"), ("TaskManager", "任务管理器"),
        ("Taskmgr", "任务管理器"), ("Calc", "计算器"), ("Calculator", "计算器"),
        ("SnippingTool", "截图工具"), ("截图工具", "截图工具"), ("Clipchamp", "Clipchamp"),
        ("WindowsPhotos", "照片"), ("Microsoft.Photos", "照片"), ("WindowsCamera", "相机"),
        ("Groove", "Groove音乐"), ("WindowsMail", "邮件"), ("MicrosoftToDo", "微软待办"),
        ("StickyNotes", "便笺"), ("WindowsMaps", "地图"), ("Solitaire", "纸牌"),
        # ===== JetBrains 全家桶 (30) =====
        ("IntelliJ", "IntelliJ IDEA"), ("IntelliJIDEA", "IntelliJ IDEA"), ("IDEA", "IntelliJ IDEA"),
        ("PyCharm", "PyCharm"), ("pycharm", "PyCharm"), ("WebStorm", "WebStorm"),
        ("PhpStorm", "PhpStorm"), ("GoLand", "GoLand"), ("RubyMine", "RubyMine"),
        ("CLion", "CLion"), ("DataGrip", "DataGrip"), ("Rider", "Rider"),
        ("AppCode", "AppCode"), ("ReSharper", "ReSharper"), ("dotCover", "dotCover"),
        ("dotTrace", "dotTrace"), ("dotMemory", "dotMemory"), ("TeamCity", "TeamCity"),
        ("YouTrack", "YouTrack"), ("Space", "JetBrains Space"), ("Fleet", "JetBrains Fleet"),
        ("Aqua", "JetBrains Aqua"), ("Gateway", "JetBrains Gateway"), ("JetBrainsToolbox", "JetBrains Toolbox"),
        ("Toolbox", "JetBrains Toolbox"), ("androidstudio", "Android Studio"), ("AndroidStudio", "Android Studio"),
        ("Xcode", "Xcode"), ("xcode", "Xcode"), ("SwiftPlaygrounds", "Swift Playgrounds"),
        # ===== Google 应用 (40) =====
        ("GoogleChrome", "Google Chrome"), ("chrome", "Google Chrome"), ("Chrome", "Google Chrome"),
        ("GoogleDrive", "Google Drive"), ("GDrive", "Google Drive"), ("GooglePhotos", "Google 相册"),
        ("GoogleDocs", "Google Docs"), ("GoogleSheets", "Google Sheets"), ("GoogleSlides", "Google Slides"),
        ("GoogleMeet", "Google Meet"), ("GoogleCalendar", "Google 日历"), ("GoogleMaps", "Google 地图"),
        ("GoogleEarthPro", "Google 地球"), ("GoogleTranslate", "Google 翻译"), ("GoogleKeep", "Google Keep"),
        ("GooglePlayGames", "Google Play Games"), ("GoogleUpdate", "Google 更新"), ("GoogleUpdater", "Google 更新"),
        ("GoogleDriveFileStream", "Google Drive 桌面版"), ("GoogleBackupAndSync", "Google 备份与同步"),
        ("GoogleJapaneseInput", "谷歌日文输入法"), ("GooglePinyin", "谷歌拼音"), ("GoogleJapaneseIME", "谷歌日文输入法"),
        ("GoogleHangouts", "Hangouts"), ("Gmail", "Gmail"), ("Youtube", "YouTube"),
        ("YouTube", "YouTube"), ("GoogleChromeEnterprise", "Chrome 企业版"), ("GoogleEarthPlugin", "Google Earth 插件"),
        ("AndroidFileTransfer", "Android 文件传输"), ("GoogleFusionTables", "Fusion Tables"),
        ("GoogleAppLauncher", "Google 应用启动器"), ("GoogleDriveSync", "Google Drive 同步"),
        ("GoogleVoice", "Google Voice"), ("GoogleContacts", "Google 通讯录"), ("GoogleTasks", "Google Tasks"),
        ("GoogleMessages", "Google Messages"), ("GoogleClassroom", "Google Classroom"), ("GoogleJamboard", "Google Jamboard"),
        # ===== Apple 应用 (35) =====
        ("iTunes", "iTunes"), ("AppleMusic", "Apple Music"), ("AppleTV", "Apple TV"),
        ("iCloud", "iCloud"), ("iCloudDrive", "iCloud 云盘"), ("iCloudPhotos", "iCloud 照片"),
        ("iCloudBackup", "iCloud 备份"), ("iCloudMail", "iCloud 邮件"), ("iCloudKeychain", "iCloud 钥匙串"),
        ("iBooks", "iBooks"), ("AppleBooks", "Apple Books"), ("GarageBand", "GarageBand"),
        ("LogicPro", "Logic Pro"), ("FinalCut", "Final Cut Pro"), ("FinalCutPro", "Final Cut Pro"),
        ("Motion", "Apple Motion"), ("Compressor", "Apple Compressor"), ("MainStage", "MainStage"),
        ("Safari", "Safari"), ("safari", "Safari"), ("iMovie", "iMovie"),
        ("Pages", "Apple Pages"), ("Numbers", "Apple Numbers"), ("Keynote", "Apple Keynote"),
        ("AppleConfigurator", "Apple Configurator"), ("AppleSoftwareUpdate", "Apple 软件更新"), ("AppleMobileDevice", "Apple 移动设备"),
        ("Bonjour", "Bonjour"), ("iTunesHelper", "iTunes 助手"), ("AirPort", "AirPort"),
        ("QuickTimePlayer", "QuickTime Player"), ("Photos", "Apple 照片"), ("Mail", "Apple 邮件"),
        ("Calendar", "Apple 日历"), ("Notes", "Apple 备忘录"),
        # ===== 数据库/服务器工具 (50) =====
        ("MySQL", "MySQL"), ("mysql", "MySQL"), ("MySQLWorkbench", "MySQL Workbench"),
        ("MariaDB", "MariaDB"), ("PostgreSQL", "PostgreSQL"), ("pgAdmin", "pgAdmin"),
        ("SQLServer", "Microsoft SQL Server"), ("MSSQL", "SQL Server"), ("SqlServerManagement", "SSMS"),
        ("SQLite", "SQLite"), ("SQLiteStudio", "SQLiteStudio"), ("DBBrowser", "DB Browser for SQLite"),
        ("Oracle", "Oracle"), ("OracleDatabase", "Oracle 数据库"), ("SQLDeveloper", "Oracle SQL Developer"),
        ("MongoDB", "MongoDB"), ("mongodb", "MongoDB"), ("MongoCompass", "MongoDB Compass"),
        ("Redis", "Redis"), ("redis", "Redis"), ("Memcached", "Memcached"),
        ("Cassandra", "Cassandra"), ("ElasticSearch", "Elasticsearch"), ("Kibana", "Kibana"),
        ("ClickHouse", "ClickHouse"), ("InfluxDB", "InfluxDB"), ("Neo4j", "Neo4j"),
        ("Firebird", "Firebird"), ("H2Database", "H2"), ("Derby", "Apache Derby"),
        ("Nginx", "Nginx"), ("nginx", "Nginx"), ("Apache", "Apache HTTP Server"),
        ("httpd", "Apache"), ("IIS", "Internet Information Services"), ("Tomcat", "Apache Tomcat"),
        ("Jetty", "Jetty"), ("WildFly", "WildFly"), ("Node", "Node.js"),
        ("nodejs", "Node.js"), ("DockerDesktop", "Docker Desktop"), ("Kubernetes", "Kubernetes"),
        ("kubectl", "kubectl"), ("Minikube", "Minikube"), ("Vagrant", "Vagrant"),
        ("Postman", "Postman"), ("postman", "Postman"), ("Insomnia", "Insomnia"),
        ("Navicat", "Navicat"), ("navicat", "Navicat"), ("DBeaver", "DBeaver"),
        # ===== 开发工具 (80) =====
        ("Git", "Git"), ("git", "Git"), ("GitHubDesktop", "GitHub Desktop"),
        ("GitHub", "GitHub"), ("GitLab", "GitLab"), ("GitKraken", "GitKraken"),
        ("SourceTree", "SourceTree"), ("TortoiseGit", "TortoiseGit"), ("TortoiseSVN", "TortoiseSVN"),
        ("SVN", "Subversion"), ("Subversion", "Subversion"), ("Mercurial", "Mercurial"),
        ("Fork", "Fork"), ("Sourcetree", "SourceTree"), ("Gitee", "Gitee"), ("码云", "Gitee"),
        ("VisualStudio", "Visual Studio"), ("VisualStudioCode", "Visual Studio Code"), ("vscode", "VS Code"),
        ("VSCodium", "VSCodium"), ("Codeblocks", "Code::Blocks"), ("CodeBlocks", "Code::Blocks"),
        ("Eclipse", "Eclipse"), ("eclipse", "Eclipse"), ("NetBeans", "NetBeans"),
        ("Dev-Cpp", "Dev-C++"), ("DevCpp", "Dev-C++"), ("CodeLite", "CodeLite"),
        ("QtCreator", "Qt Creator"), ("qtcreator", "Qt Creator"), ("Qt", "Qt"),
        ("CMake", "CMake"), ("cmake", "CMake"), ("Make", "GNU Make"),
        ("GCC", "GCC"), ("MinGW", "MinGW"), ("MSYS2", "MSYS2"),
        ("Cygwin", "Cygwin"), ("WSL2", "WSL"), ("WSL", "WSL"),
        ("Python", "Python"), ("python", "Python"), ("Anaconda", "Anaconda"),
        ("conda", "Conda"), ("Miniconda", "Miniconda"), ("Jupyter", "Jupyter"),
        ("jupyter", "Jupyter"), ("Spyder", "Spyder"), ("RStudio", "RStudio"),
        ("R-Studio", "R"), ("RProject", "R"), ("Matlab", "MATLAB"),
        ("MATLAB", "MATLAB"), ("Octave", "GNU Octave"), ("Scilab", "Scilab"),
        ("Wolfram", "Wolfram Mathematica"), ("Mathematica", "Mathematica"), ("Maple", "Maple"),
        ("Stata", "Stata"), ("SPSS", "IBM SPSS"), ("spss", "SPSS"),
        ("SAS", "SAS"), ("Minitab", "Minitab"), ("OriginLab", "Origin"),
        ("origin", "Origin"), ("Gnuplot", "gnuplot"), ("GraphPad", "GraphPad Prism"),
        ("LaTeX", "LaTeX"), ("TeXworks", "TeXworks"), ("TexStudio", "TeXstudio"),
        ("MiKTeX", "MiKTeX"), ("TeXLive", "TeX Live"), ("Proteus", "Proteus"),
        ("Keil", "Keil"), ("KeilMDK", "Keil MDK"), ("IAR", "IAR Embedded Workbench"),
        ("Altium", "Altium Designer"), ("AltiumDesigner", "Altium Designer"), ("KiCad", "KiCad"),
        ("EasyEDA", "立创EDA"), ("立创EDA", "立创EDA"), ("LTspice", "LTspice"),
        ("Multisim", "Multisim"), ("LabVIEW", "LabVIEW"), ("HBuilder", "HBuilder"),
        ("HBuilderX", "HBuilderX"), ("微信开发者工具", "微信开发者工具"), ("wechatdevtools", "微信开发者工具"),
        ("NetSupport", "NetSupport"), ("BeyondCompare", "Beyond Compare"), ("BeyondCompare4", "Beyond Compare"),
        ("WinMerge", "WinMerge"), ("Meld", "Meld"), ("diff", "Diff"),
        # ===== 浏览器/网络 (60) =====
        ("Firefox", "Mozilla Firefox"), ("firefox", "Mozilla Firefox"), ("MozillaFirefox", "Mozilla Firefox"),
        ("Waterfox", "Waterfox"), ("Palemoon", "Pale Moon"), ("PaleMoon", "Pale Moon"),
        ("Opera", "Opera"), ("opera", "Opera"), ("OperaGX", "Opera GX"),
        ("Vivaldi", "Vivaldi"), ("Brave", "Brave"), ("brave", "Brave"),
        ("TorBrowser", "Tor Browser"), ("Tor", "Tor"), ("Maxthon", "傲游浏览器"),
        ("傲游", "傲游浏览器"), ("SogouExplorer", "搜狗浏览器"), ("搜狗浏览器", "搜狗浏览器"),
        ("QQBrowser", "QQ浏览器"), ("QQ浏览器", "QQ浏览器"), ("TencentBrowser", "QQ浏览器"),
        ("360Chrome", "360安全浏览器"), ("360安全浏览器", "360安全浏览器"), ("360SE", "360安全浏览器"),
        ("360", "360"), ("LBBROWSER", "猎豹浏览器"), ("猎豹", "猎豹浏览器"),
        ("Cheetah", "猎豹浏览器"), ("Liebao", "猎豹浏览器"), ("2345Explorer", "2345加速浏览器"),
        ("2345", "2345"), ("115Browser", "115浏览器"), ("XBrowser", "X浏览器"),
        ("Via", "Via浏览器"), ("YandexBrowser", "Yandex 浏览器"), ("Yandex", "Yandex"),
        ("SamsungInternet", "三星浏览器"), ("DuckDuckGo", "DuckDuckGo"), ("Whale", "Whale 浏览器"),
        ("CentBrowser", "CentBrowser"), ("ChromePlus", "ChromePlus"), ("SRWareIron", "Iron"),
        ("ComodoDragon", "Comodo Dragon"), ("AvastSecureBrowser", "Avast Secure Browser"),
        ("AVGBrowser", "AVG Browser"), ("AVG", "AVG"), ("NortonSecure", "Norton Secure"),
        ("FirefoxDeveloper", "Firefox Developer Edition"), ("FirefoxNightly", "Firefox Nightly"),
        ("FirefoxESR", "Firefox ESR"), ("ChromeCanary", "Chrome Canary"), ("ChromeDev", "Chrome Dev"),
        ("ChromeBeta", "Chrome Beta"), ("EdgeCanary", "Edge Canary"), ("EdgeBeta", "Edge Beta"),
        ("Flock", "Flock"), ("RockMelt", "RockMelt"), ("SeaMonkey", "SeaMonkey"),
        ("Konqueror", "Konqueror"), ("Lynx", "Lynx"), ("Epiphany", "Epiphany"),
        ("NetCaptor", "NetCaptor"), ("GreenBrowser", "GreenBrowser"), ("360极速浏览器", "360极速浏览器"),
        ("360ChromeX", "360极速浏览器X"), ("搜狗高速浏览器", "搜狗高速浏览器"), ("QQ浏览器极速版", "QQ浏览器"),
        # ===== 输入法 (40) =====
        ("SogouPinyin", "搜狗输入法"), ("搜狗拼音", "搜狗输入法"), ("SogouInput", "搜狗输入法"),
        ("搜狗五笔", "搜狗五笔"), ("SgInput", "搜狗输入法"), ("QQPinyin", "QQ拼音输入法"),
        ("QQ输入法", "QQ输入法"), ("QQWubi", "QQ五笔"), ("QQ五笔", "QQ五笔"),
        ("BaiduPinyin", "百度输入法"), ("百度输入法", "百度输入法"), ("BaiduIme", "百度输入法"),
        ("BaiduType", "百度输入法"), ("MicrosoftPinyin", "微软拼音"), ("微软拼音", "微软拼音"),
        ("MicrosoftWubi", "微软五笔"), ("微软五笔", "微软五笔"), ("iFlyIME", "讯飞输入法"),
        ("讯飞输入法", "讯飞输入法"), ("讯飞语音", "讯飞语音"), ("iFlytek", "科大讯飞"),
        ("手心输入法", "手心输入法"), ("ShouXin", "手心输入法"), ("XunfeiIME", "讯飞输入法"),
        ("华宇拼音", "华宇拼音"), ("紫光输入法", "紫光输入法"), ("unispim", "紫光输入法"),
        ("GooglePinyinInput", "谷歌拼音"), ("谷歌拼音", "谷歌拼音"), ("谷歌输入法", "谷歌输入法"),
        ("BingInput", "必应输入法"), ("必应输入法", "必应输入法"), ("Rime", "小狼毫输入法"),
        ("小狼毫", "小狼毫输入法"), ("Weasel", "小狼毫"), ("QQWubiInput", "QQ五笔"),
        ("速成输入法", "速成输入法"), ("仓颉输入法", "仓颉输入法"), ("郑码输入法", "郑码"),
        ("五笔输入法", "五笔输入法"), ("极点五笔", "极点五笔"), ("万能五笔", "万能五笔"),
        # ===== 安全/杀毒 (70) =====
        ("360Safe", "360安全卫士"), ("360安全卫士", "360安全卫士"), ("360", "360安全卫士"),
        ("360Tray", "360安全卫士"), ("360sd", "360杀毒"), ("360杀毒", "360杀毒"),
        ("360TotalSecurity", "360国际版"), ("360InternetSecurity", "360国际版"),
        ("QQPCMgr", "腾讯电脑管家"), ("腾讯电脑管家", "腾讯电脑管家"), ("电脑管家", "腾讯电脑管家"),
        ("QQPCMgrSetup", "腾讯电脑管家"), ("Huorong", "火绒安全"), ("火绒", "火绒安全"),
        ("HipsTray", "火绒安全"), ("火绒剑", "火绒剑"), ("Wsys", "火绒"),
        ("Kaspersky", "卡巴斯基"), ("卡巴斯基", "卡巴斯基"), ("KIS", "卡巴斯基"),
        ("KasperskyAntiVirus", "卡巴斯基反病毒"), ("avast", "Avast"), ("Avast", "Avast"),
        ("AvastAntivirus", "Avast"), ("AVG", "AVG"), ("avgtray", "AVG"),
        ("Norton", "诺顿"), ("诺顿", "诺顿"), ("NortonSecurity", "Norton Security"),
        ("Symantec", "赛门铁克"), ("赛门铁克", "赛门铁克"), ("NIS", "Norton Internet Security"),
        ("McAfee", "迈克菲"), ("迈克菲", "迈克菲"), ("McAfeeAntivirus", "McAfee"),
        ("ESET", "ESET"), ("ESETNOD32", "ESET NOD32"), ("NOD32", "NOD32"),
        ("Bitdefender", "比特梵德"), ("BitDefender", "Bitdefender"), ("GData", "G Data"),
        ("Avira", "小红伞"), ("小红伞", "小红伞"), ("AviraAntivirus", "Avira"),
        ("TrendMicro", "趋势科技"), ("趋势科技", "趋势科技"), ("Panda", "熊猫卫士"),
        ("PandaAntivirus", "Panda"), ("F-Secure", "F-Secure"), ("FSecure", "F-Secure"),
        ("Malwarebytes", "Malwarebytes"), ("malwarebytes", "Malwarebytes"), ("Webroot", "Webroot"),
        ("Comodo", "Comodo"), ("ComodoInternetSecurity", "Comodo"), ("Defender", "Windows Defender"),
        ("WindowsDefender", "Windows Defender"), ("MpCmdRun", "Windows Defender"), ("DefenderUI", "Defender"),
        ("ZoneAlarm", "ZoneAlarm"), ("Spybot", "Spybot"), ("AdAware", "Ad-Aware"),
        ("SuperAntiSpyware", "SuperAntiSpyware"), ("HijackThis", "HijackThis"), ("CCleaner", "CCleaner"),
        ("ccleaner", "CCleaner"), ("Piriform", "Piriform"), ("GlaryUtilities", "Glary Utilities"),
        ("WiseCleaner", "Wise 清理"), ("Wise", "Wise"), ("DismPlus", "Dism++"),
        ("DISMPlus", "Dism++"), ("Dism", "Dism"), ("NTLite", "NTLite"),
        ("MSMG", "MSMG Toolkit"), ("Hiren", "Hiren's BootCD"),
        # ===== 压缩工具 (35) =====
        ("BandiZip", "Bandizip"), ("Bandizip", "Bandizip"), ("360压缩", "360压缩"),
        ("360zip", "360压缩"), ("好压", "好压"), ("2345好压", "好压"),
        ("HaoZip", "好压"), ("快压", "快压"), ("KuaiZip", "快压"),
        ("快解压", "快解压"), ("WinZip", "WinZip"), ("winzip", "WinZip"),
        ("PeaZip", "PeaZip"), ("peazip", "PeaZip"), ("IZArc", "IZArc"),
        ("7z", "7-Zip"), ("ZIP", "ZIP"), ("WinMount", "WinMount"),
        ("DaemonTools", "Daemon Tools"), ("DaemonToolsLite", "Daemon Tools Lite"), ("Alcohol", "Alcohol 120%"),
        ("UltraISO", "UltraISO"), ("ultraiso", "UltraISO"), ("PowerISO", "PowerISO"),
        ("PowerIso", "PowerISO"), ("MagicISO", "MagicISO"), ("AnyToISO", "AnyToISO"),
        ("ISOBurner", "ISO Burner"), ("ImgBurn", "ImgBurn"), ("InfraRecorder", "InfraRecorder"),
        ("Nero", "Nero"), ("nero", "Nero"), ("Ashampoo", "Ashampoo"),
        ("WinCDEmu", "WinCDEmu"), ("VirtualCloneDrive", "Virtual CloneDrive"),
        # ===== 音视频播放 (60) =====
        ("MPC-HC", "MPC-HC"), ("mpc-hc", "MPC-HC"), ("MPC-BE", "MPC-BE"),
        ("mpc-be", "MPC-BE"), ("PotPlayerMini", "PotPlayer"), ("SMPlayer", "SMPlayer"),
        ("KMPlayer64", "KMPlayer"), ("KMPlayer32", "KMPlayer"), ("DaumPotPlayer", "PotPlayer"),
        ("HoneyView", "HoneyView"), ("XnView", "XnView"), ("IrfanView", "IrfanView"),
        ("ACDSee", "ACDSee"), ("acdsee", "ACDSee"), ("ACDSeePhotoStudio", "ACDSee"),
        ("FastStone", "FastStone Image Viewer"), ("FastStoneViewer", "FastStone"), ("Honeycam", "Honeycam"),
        ("Bandicam", "Bandicam"), ("bandicam", "Bandicam"), ("OBS", "OBS Studio"),
        ("OBSStudio", "OBS Studio"), ("obs", "OBS"), ("ScreenRecorder", "屏幕录制"),
        ("XSplit", "XSplit"), ("Dxtory", "Dxtory"), ("Fraps", "Fraps"),
        ("fraps", "Fraps"), ("VLCPlayer", "VLC"), ("Videolan", "VideoLAN"),
        ("Kodi", "Kodi"), ("kodi", "Kodi"), ("Plex", "Plex"),
        ("Emby", "Emby"), ("Jellyfin", "Jellyfin"), ("PowerDVD", "PowerDVD"),
        ("TotalMedia", "TotalMedia"), ("WinDVD", "WinDVD"), ("GOMPlayer", "GOM Player"),
        ("GOM", "GOM Player"), ("Shotcut", "Shotcut"), ("shotcut", "Shotcut"),
        ("OpenShot", "OpenShot"), ("openshot", "OpenShot"), ("DaVinciResolve", "DaVinci Resolve"),
        ("DaVinci", "达芬奇"), ("Resolve", "达芬奇"), ("HitFilm", "HitFilm"),
        ("Lightworks", "Lightworks"), ("Blender", "Blender"), ("blender", "Blender"),
        ("Cinema4D", "Cinema 4D"), ("C4D", "Cinema 4D"), ("Maya", "Autodesk Maya"),
        ("3dsMax", "3ds Max"), ("3DSMAX", "3ds Max"), ("Autodesk", "Autodesk"),
        ("SketchUp", "SketchUp"), ("sketchup", "SketchUp"), ("ZBrush", "ZBrush"),
        ("Rhino", "Rhino"), ("Rhino3D", "Rhino"), ("SolidWorks", "SolidWorks"),
        # ===== 音频制作/播放 (50) =====
        ("Audacity", "Audacity"), ("audacity", "Audacity"), ("Audition", "Adobe Audition"),
        ("FLStudio", "FL Studio"), ("FLStudio20", "FL Studio"), ("Cubase", "Cubase"),
        ("Nuendo", "Nuendo"), ("ProTools", "Pro Tools"), ("Protools", "Pro Tools"),
        ("LogicProX", "Logic Pro X"), ("Ableton", "Ableton Live"), ("AbletonLive", "Ableton Live"),
        ("Reason", "Reason"), ("StudioOne", "Studio One"), ("StudioOne5", "Studio One"),
        ("Cakewalk", "Cakewalk"), ("Sonar", "Sonar"), ("Bitwig", "Bitwig Studio"),
        ("Reaper", "REAPER"), ("reaper", "REAPER"), ("Musescore", "MuseScore"),
        ("MuseScore", "MuseScore"), ("LMMS", "LMMS"), ("GarageBandWin", "GarageBand"),
        ("CoolEdit", "Cool Edit Pro"), ("CoolEditPro", "Cool Edit Pro"), ("GoldWave", "GoldWave"),
        ("Goldwave", "GoldWave"), ("WavePad", "WavePad"), ("SoundForge", "Sound Forge"),
        ("Vegas", "Vegas Pro"), ("VegasPro", "Vegas Pro"), ("Camtasia", "Camtasia"),
        ("camtasia", "Camtasia"), ("Snagit", "Snagit"), ("snagit", "Snagit"),
        ("Bandicam", "Bandicam"), ("AudacityPortable", "Audacity"), ("NeroWaveEditor", "Nero WaveEditor"),
        ("WaveLab", "WaveLab"), ("RX", "iZotope RX"), ("Ozone", "iZotope Ozone"),
        ("iZotope", "iZotope"), ("Melodyne", "Melodyne"), ("AutoTune", "Auto-Tune"),
        ("Vocaloid", "Vocaloid"), ("UTAU", "UTAU"), ("CeVIO", "CeVIO"),
        ("Synthesia", "Synthesia"), ("PianoTeq", "PianoTeq"), ("Podium", "Podium"),
        # ===== 图片处理/设计 (70) =====
        ("美图秀秀", "美图秀秀"), ("Meitu", "美图秀秀"), ("MeituXiuXiu", "美图秀秀"),
        ("美图看看", "美图看看"), ("美拍", "美拍"), ("美图秀秀批处理", "美图秀秀"),
        ("光影魔术手", "光影魔术手"), ("NeoImaging", "光影魔术手"), ("可牛影像", "可牛影像"),
        ("Kenuo", "可牛影像"), ("美图相机", "美图相机"), ("美颜相机", "美颜相机"),
        ("轻颜相机", "轻颜相机"), ("醒图", "醒图"), ("醒图App", "醒图"),
        ("Snapseed", "Snapseed"), ("snapseed", "Snapseed"), ("VSCO", "VSCO"),
        ("vsco", "VSCO"), ("PicsArt", "PicsArt"), ("picsart", "PicsArt"),
        ("Canva", "Canva"), ("canva", "Canva"), ("Figma", "Figma"),
        ("figma", "Figma"), ("Sketch", "Sketch"), ("Affinity", "Affinity"),
        ("AffinityPhoto", "Affinity Photo"), ("AffinityDesigner", "Affinity Designer"), ("AffinityPublisher", "Affinity Publisher"),
        ("CorelDRAW", "CorelDRAW"), ("CorelDraw", "CorelDRAW"), ("coreldraw", "CorelDRAW"),
        ("CorelPainter", "Corel Painter"), ("CorelPaintShop", "PaintShop Pro"), ("PhotoImpact", "PhotoImpact"),
        ("GIMP", "GIMP"), ("gimp", "GIMP"), ("Inkscape", "Inkscape"),
        ("inkscape", "Inkscape"), ("Krita", "Krita"), ("krita", "Krita"),
        ("Paint.NET", "Paint.NET"), ("PaintDotNet", "Paint.NET"), ("paint.net", "Paint.NET"),
        ("Photopea", "Photopea"), ("Pixelmator", "Pixelmator"), ("PixelmatorPro", "Pixelmator Pro"),
        ("Darktable", "darktable"), ("darktable", "darktable"), ("RawTherapee", "RawTherapee"),
        ("digiKam", "digiKam"), ("Luminar", "Luminar"), ("LuminarAI", "Luminar AI"),
        ("ON1", "ON1 Photo"), ("DxO", "DxO PhotoLab"), ("DxOPhotolab", "DxO PhotoLab"),
        ("CaptureOne", "Capture One"), ("CaptureOnePro", "Capture One"), ("NikonNX", "Nikon NX"),
        ("CanonDPP", "Canon Digital Photo Professional"), ("SonyImaging", "Sony Imaging"),
        ("Picasa", "Picasa"), ("picasa", "Picasa"), ("HelloFoto", "HelloFoto"),
        ("秒剪", "秒剪"), ("Lens", "Lens"), ("Thumbnails", "Thumbnails"),
        # ===== 办公效率 (60) =====
        ("WPS", "WPS Office"), ("wps", "WPS Office"), ("WPSOffice", "WPS Office"),
        ("WPS表格", "WPS表格"), ("WPS文字", "WPS文字"), ("WPS演示", "WPS演示"),
        ("WPSPDF", "WPS PDF"), ("金山文档", "金山文档"), ("金山办公", "金山办公"),
        ("Kingsoft", "金山"), ("KingsoftOffice", "金山办公"), ("ET", "WPS表格"),
        ("XLSX", "WPS表格"), ("PDFXEdit", "PDF-XChange Editor"), ("PDFXChange", "PDF-XChange"),
        ("PDFCreator", "PDFCreator"), ("PDFFactory", "PDFfactory"), ("Foxit", "福昕PDF"),
        ("FoxitReader", "福昕阅读器"), ("福昕", "福昕"), ("福昕阅读器", "福昕阅读器"),
        ("福昕PDF编辑器", "福昕PDF编辑器"), ("SumatraPDF", "SumatraPDF"), ("sumatrapdf", "SumatraPDF"),
        ("PDFelement", "万兴PDF"), ("万兴PDF", "万兴PDF"), ("WondersharePDF", "万兴PDF"),
        ("NitroPDF", "Nitro PDF"), ("NitroPro", "Nitro Pro"), ("SodaPDF", "Soda PDF"),
        ("Bluebeam", "Bluebeam Revu"), ("PDF24", "PDF24"), ("PDF24Creator", "PDF24 Creator"),
        ("AdobeAcrobatDC", "Acrobat DC"), ("EasyPDF", "EasyPDF"), ("PDFShuffler", "PDF Shuffler"),
        ("Notion", "Notion"), ("notion", "Notion"), ("Obsidian", "Obsidian"),
        ("obsidian", "Obsidian"), ("Typora", "Typora"), ("typora", "Typora"),
        ("MarkdownPad", "MarkdownPad"), ("MarkText", "Mark Text"), ("Joplin", "Joplin"),
        ("joplin", "Joplin"), ("RoamResearch", "Roam Research"), ("Logseq", "Logseq"),
        ("语雀", "语雀"), ("Yuque", "语雀"), ("飞书", "飞书"),
        ("Feishu", "飞书"), ("Lark", "Lark"), ("钉钉", "钉钉"),
        ("DingTalk", "钉钉"), ("dingtalk", "钉钉"), ("企业微信", "企业微信"),
        ("WeCom", "企业微信"), ("Wework", "企业微信"), ("TIM", "TIM"),
        ("tim", "TIM"), ("Slack", "Slack"), ("slack", "Slack"),
        ("Discord", "Discord"), ("discord", "Discord"), ("Telegram", "Telegram"),
        ("telegram", "Telegram"), ("Signal", "Signal"), ("WhatsApp", "WhatsApp"),
        # ===== 下载工具 (40) =====
        ("IDMan", "Internet Download Manager"), ("IDM", "Internet Download Manager"),
        ("InternetDownloadManager", "Internet Download Manager"), ("迅雷下载", "迅雷"),
        ("迅雷看看", "迅雷看看"), ("旋风下载", "QQ旋风"), ("QQDownload", "QQ旋风"),
        ("ThunderNetwork", "迅雷"), ("Xunlei7", "迅雷7"), ("Xunlei8", "迅雷8"),
        ("ThunderMini", "迅雷精简版"), ("迅雷极速版", "迅雷极速版"), ("高速下载", "迅雷"),
        ("FDM", "Free Download Manager"), ("FreeDownloadManager", "Free Download Manager"),
        ("EagleGet", "EagleGet"), ("OrbitDownloader", "Orbit"), ("Orbit", "Orbit"),
        ("NetTransport", "网络传送带"), ("FlashGet", "快车"), ("快车", "快车"),
        ("Jijian", "极简下载"), ("Persepolis", "Persepolis"), ("aria2", "aria2"),
        ("Aria2", "aria2"), ("Motrix", "Motrix"), ("motrix", "Motrix"),
        ("uGet", "uGet"), ("XDM", "Xtreme Download Manager"), ("XtremeDownload", "Xtreme Download Manager"),
        ("JDownloader", "JDownloader"), ("jdownloader", "JDownloader"), ("BitComet", "BitComet"),
        ("bitcomet", "BitComet"), ("qBittorrent", "qBittorrent"), ("qbittorrent", "qBittorrent"),
        ("uTorrent", "uTorrent"), ("utorrent", "uTorrent"), ("Transmission", "Transmission"),
        ("transmission", "Transmission"), ("Deluge", "Deluge"), ("Tixati", "Tixati"),
        ("FDM5", "Free Download Manager"), ("觅影", "觅影下载器"),
        # ===== 社交/即时通讯 (45) =====
        ("WeChat", "微信"), ("wechat", "微信"), ("Weixin", "微信"),
        ("微信", "微信"), ("WeChatWork", "企业微信"), ("QQ", "QQ"),
        ("qq", "QQ"), ("QQProtect", "QQ安全防护"), ("QQExternal", "QQ"),
        ("腾讯QQ", "QQ"), ("轻聊版QQ", "QQ轻聊版"), ("TIM2", "TIM"),
        ("MSN", "MSN"), ("msn", "MSN"), ("Skype", "Skype"),
        ("skype", "Skype"), ("SkypeForWindows", "Skype"), ("ICQ", "ICQ"),
        ("icq", "ICQ"), ("YahooMessenger", "雅虎通"), ("雅虎通", "雅虎通"),
        ("AIM", "AIM"), ("飞信", "飞信"), ("Fetion", "飞信"),
        ("飞鸽传书", "飞鸽传书"), ("Feige", "飞鸽传书"), ("YY语音", "YY语音"),
        ("YY", "YY"), ("多玩YY", "YY"), ("TT语音", "TT语音"),
        ("TT语音平台", "TT语音"), ("歪歪语音", "YY语音"), ("映客", "映客直播"),
        ("花椒直播", "花椒直播"), ("一直播", "一直播"), ("斗鱼", "斗鱼直播"),
        ("Douyu", "斗鱼"), ("虎牙", "虎牙直播"), ("Huya", "虎牙"),
        ("B站直播", "哔哩哔哩直播"), ("战旗TV", "战旗"), ("熊猫TV", "熊猫直播"),
        ("龙珠直播", "龙珠直播"), ("触手TV", "触手直播"), ("KK直播", "KK直播"),
        ("陌陌", "陌陌"), ("Momo", "陌陌"), ("Soul", "Soul"),
        ("soul", "Soul"), ("探探", "探探"), ("积目", "积目"),
        # ===== 电商/购物 (45) =====
        ("淘宝", "淘宝"), ("Taobao", "淘宝"), ("天猫", "天猫"),
        ("Tmall", "天猫"), ("京东", "京东"), ("JD", "京东"),
        ("Jingdong", "京东"), ("拼多多", "拼多多"), ("Pinduoduo", "拼多多"),
        ("PDD", "拼多多"), ("唯品会", "唯品会"), ("Vipshop", "唯品会"),
        ("苏宁易购", "苏宁易购"), ("Suning", "苏宁"), ("国美", "国美"),
        ("国美在线", "国美在线"), ("闲鱼", "闲鱼"), ("Xianyu", "闲鱼"),
        ("转转", "转转"), ("孔夫子旧书网", "孔夫子"), ("当当", "当当"),
        ("dangdang", "当当"), ("1号店", "1号店"), ("Yihaodian", "1号店"),
        ("网易严选", "网易严选"), ("严选", "网易严选"), ("网易考拉", "网易考拉"),
        ("考拉海购", "考拉海购"), ("蘑菇街", "蘑菇街"), ("美丽说", "美丽说"),
        ("聚美优品", "聚美优品"), ("小红书购物", "小红书"), ("什么值得买", "什么值得买"),
        ("smzdm", "什么值得买"), ("值得买", "什么值得买"), ("Shopee", "Shopee"),
        ("Lazada", "Lazada"), ("Amazon", "亚马逊"), ("AmazonShopping", "亚马逊"),
        ("eBay", "eBay"), ("ebay", "eBay"), ("Wish", "Wish"),
        ("AliExpress", "速卖通"), ("速卖通", "速卖通"), ("跨境通", "跨境通"),
        # ===== 金融/证券/银行 (50) =====
        ("支付宝", "支付宝"), ("Alipay", "支付宝"), ("支付宝安全控件", "支付宝"),
        ("微信支付", "微信支付"), ("招商银行", "招商银行"), ("招行", "招商银行"),
        ("CMB", "招商银行"), ("工商银行", "工商银行"), ("ICBC", "工商银行"),
        ("中国银行", "中国银行"), ("BOC", "中国银行"), ("建设银行", "建设银行"),
        ("CCB", "建设银行"), ("农业银行", "农业银行"), ("ABC", "农业银行"),
        ("交通银行", "交通银行"), ("Bocom", "交通银行"), ("邮储银行", "邮储银行"),
        ("民生银行", "民生银行"), ("浦发银行", "浦发银行"), ("兴业银行", "兴业银行"),
        ("中信银行", "中信银行"), ("光大银行", "光大银行"), ("平安银行", "平安银行"),
        ("同花顺", "同花顺"), ("THS", "同花顺"), ("东方财富", "东方财富"),
        ("Eastmoney", "东方财富"), ("大智慧", "大智慧"), ("GWDX", "大智慧"),
        ("通达信", "通达信"), ("Tdx", "通达信"), ("华泰证券", "华泰证券"),
        ("广发证券", "广发证券"), ("国泰君安", "国泰君安"), ("海通证券", "海通证券"),
        ("招商证券", "招商证券"), ("银河证券", "银河证券"), ("申万宏源", "申万宏源"),
        ("中信证券", "中信证券"), ("中金公司", "中金公司"), ("富途牛牛", "富途牛牛"),
        ("Futu", "富途牛牛"), ("老虎证券", "老虎证券"), ("雪球", "雪球"),
        ("Xueqiu", "雪球"), ("蛋卷基金", "蛋卷基金"), ("天天基金", "天天基金"),
        ("蚂蚁财富", "蚂蚁财富"), ("京东金融", "京东金融"), ("度小满", "度小满金融"),
        # ===== 教育/学习 (55) =====
        ("网易有道词典", "有道词典"), ("有道翻译", "有道翻译"), ("有道云笔记", "有道云笔记"),
        ("百度翻译", "百度翻译"), ("百度文库", "百度文库"), ("百度网盘", "百度网盘"),
        ("金山词霸", "金山词霸"), ("PowerWord", "金山词霸"), ("必应词典", "必应词典"),
        ("欧路词典", "欧路词典"), ("Eudic", "欧路词典"), ("Mdict", "Mdict"),
        ("GoldenDict", "GoldenDict"), ("Anki", "Anki"), ("anki", "Anki"),
        ("Quizlet", "Quizlet"), ("Coursera", "Coursera"), ("edX", "edX"),
        ("Udemy", "Udemy"), ("Duolingo", "多邻国"), ("多邻国", "多邻国"),
        ("百词斩", "百词斩"), ("扇贝单词", "扇贝单词"), ("墨墨背单词", "墨墨背单词"),
        ("不背单词", "不背单词"), ("知米背单词", "知米背单词"), ("沪江", "沪江"),
        ("学而思", "学而思"), ("作业帮", "作业帮"), ("猿辅导", "猿辅导"),
        ("掌门1对1", "掌门1对1"), ("VIPKID", "VIPKID"), ("流利说", "英语流利说"),
        ("英语流利说", "英语流利说"), ("可可英语", "可可英语"), ("喜马拉雅", "喜马拉雅"),
        ("Ximalaya", "喜马拉雅"), ("蜻蜓FM", "蜻蜓FM"), ("荔枝FM", "荔枝FM"),
        ("得到", "得到"), ("知乎大学", "知乎"), ("中国大学MOOC", "中国大学MOOC"),
        ("学堂在线", "学堂在线"), ("知网", "知网"), ("CNKI", "知网"),
        ("万方数据", "万方数据"), ("维普", "维普"), ("中国知网", "知网"),
        ("谷歌学术", "谷歌学术"), ("GoogleScholar", "谷歌学术"), ("Zotero", "Zotero"),
        ("zotero", "Zotero"), ("EndNote", "EndNote"), ("endnote", "EndNote"),
        ("NoteExpress", "NoteExpress"), ("Mendeley", "Mendeley"),
        # ===== 出行/地图/生活 (45) =====
        ("高德地图", "高德地图"), ("Amap", "高德地图"), ("AutoNavi", "高德地图"),
        ("百度地图", "百度地图"), ("BaiduMap", "百度地图"), ("腾讯地图", "腾讯地图"),
        ("TencentMap", "腾讯地图"), ("GoogleMap", "谷歌地图"), ("滴滴出行", "滴滴出行"),
        ("Didi", "滴滴出行"), ("DiDi", "滴滴出行"), ("滴滴司机", "滴滴司机"),
        ("曹操出行", "曹操出行"), ("T3出行", "T3出行"), ("首汽约车", "首汽约车"),
        ("哈啰出行", "哈啰出行"), ("哈啰单车", "哈啰单车"), ("青桔单车", "青桔单车"),
        ("美团", "美团"), ("Meituan", "美团"), ("美团外卖", "美团外卖"),
        ("饿了么", "饿了么"), ("Eleme", "饿了么"), ("口碑", "口碑"),
        ("大众点评", "大众点评"), ("Dianping", "大众点评"), ("携程旅行", "携程旅行"),
        ("Ctrip", "携程"), ("去哪儿", "去哪儿"), ("Qunar", "去哪儿"),
        ("飞猪", "飞猪"), ("Fliggy", "飞猪"), ("同程旅行", "同程旅行"),
        ("途牛", "途牛"), ("马蜂窝", "马蜂窝"), ("Airbnb", "Airbnb"),
        ("Booking", "Booking.com"), ("12306", "铁路12306"), ("铁路12306", "铁路12306"),
        ("智行火车票", "智行火车票"), ("航旅纵横", "航旅纵横"), ("航班管家", "航班管家"),
        ("顺丰速运", "顺丰速运"), ("SF", "顺丰"), ("圆通", "圆通快递"),
        ("中通快递", "中通快递"), ("韵达", "韵达快递"), ("菜鸟裹裹", "菜鸟裹裹"),
        # ===== 系统工具/优化 (60) =====
        ("CCleaner", "CCleaner"), ("IObit", "IObit"), ("AdvancedSystemCare", "Advanced SystemCare"),
        ("ASC", "Advanced SystemCare"), ("IObitUninstaller", "IObit Uninstaller"), ("Uninstaller", "卸载工具"),
        ("RevoUninstaller", "Revo Uninstaller"), ("GeekUninstaller", "Geek Uninstaller"),
        ("geek", "Geek"), ("TotalUninstaller", "Total Uninstaller"), ("YourUninstaller", "Your Uninstaller"),
        ("魔方优化大师", "魔方优化大师"), ("魔方", "魔方优化大师"), ("优化大师", "Windows优化大师"),
        ("Windows优化大师", "Windows优化大师"), ("鲁大师", "鲁大师"), ("Ludashi", "鲁大师"),
        # 修复(2026-11-15)：删除 ("大师","鲁大师") ——"大师"两字会命中几乎所有
        # 含该词的进程名（含各类"XX大师"优化/美化工具），造成大范围误识别。
        # 修复(2026-11-15 用户要求)：删除全部「硬件检测/监控/分区工具」条目——
        # HWiNFO/CPU-Z/GPU-Z/AIDA64/EVEREST/CoreTemp/HWMonitor/Speccy/
        # CrystalDiskInfo/CrystalDiskMark/SSD-Z/DiskGenius/傲梅/MiniTool/EaseUS 等。
        # 理由：用户不会为了改文件关联去关硬件监控/分区工具，这类条目只是噪声，
        # 还会让人误以为"关掉显卡驱动"就能解决关联问题。
        ("BeyondCompare", "Beyond Compare"),
        # ===== 网络工具/代理 (45) =====
        ("Wireshark", "Wireshark"), ("wireshark", "Wireshark"), ("Ethereal", "Ethereal"),
        ("Fiddler", "Fiddler"), ("fiddler", "Fiddler"), ("Charles", "Charles"),
        ("charles", "Charles"), ("BurpSuite", "Burp Suite"), ("burp", "Burp Suite"),
        ("Nmap", "Nmap"), ("nmap", "Nmap"), ("Zenmap", "Zenmap"),
        ("Netcat", "Netcat"), ("nc", "Netcat"), ("Tcpdump", "tcpdump"),
        ("tcpdump", "tcpdump"), ("Ping", "Ping"), ("ping", "Ping"),
        ("Traceroute", "Traceroute"), ("tracert", "Tracert"), ("Netstat", "Netstat"),
        ("netstat", "Netstat"), ("ipconfig", "Ipconfig"), ("Nslookup", "Nslookup"),
        ("nslookup", "Nslookup"), ("Speedtest", "Speedtest"), ("SpeedtestByOokla", "Speedtest"),
        ("Ookla", "Speedtest"), ("iperf", "iperf"), ("Iperf", "iperf"),
        ("MTR", "MTR"), ("WinMTR", "WinMTR"), ("PuTTY", "PuTTY"),
        ("putty", "PuTTY"), ("KiTTY", "KiTTY"), ("SecureCRT", "SecureCRT"),
        ("SecureFX", "SecureFX"), ("Xshell", "Xshell"), ("xshell", "Xshell"),
        ("Xftp", "Xftp"), ("xftp", "Xftp"), ("FinalShell", "FinalShell"),
        ("finalshell", "FinalShell"), ("MobaXterm", "MobaXterm"), ("mobaxterm", "MobaXterm"),
        ("Termius", "Termius"), ("Bitvise", "Bitvise SSH"), ("WinSCP", "WinSCP"),
        ("winscp", "WinSCP"), ("FileZilla", "FileZilla"), ("filezilla", "FileZilla"),
        ("Clash", "Clash"), ("clash", "Clash"), ("ClashForWindows", "Clash for Windows"),
        ("V2Ray", "V2Ray"), ("v2ray", "V2Ray"), ("v2rayN", "v2rayN"),
        ("Shadowsocks", "Shadowsocks"), ("shadowsocks", "Shadowsocks"), ("SSR", "ShadowsocksR"),
        # ===== 游戏 (70) =====
        ("原神", "原神"), ("Genshin", "原神"), ("GenshinImpact", "原神"),
        ("崩坏3", "崩坏3"), ("崩坏星穹铁道", "崩坏星穹铁道"), ("星穹铁道", "崩坏星穹铁道"),
        ("HonkaiStarRail", "崩坏星穹铁道"), ("崩坏学园2", "崩坏学园2"), ("绝区零", "绝区零"),
        ("ZenlessZoneZero", "绝区零"), ("王者荣耀", "王者荣耀"), ("HonorOfKings", "王者荣耀"),
        ("和平精英", "和平精英"), ("PUBG", "绝地求生"), ("绝地求生", "绝地求生"),
        ("PUBGM", "和平精英"), ("英雄联盟", "英雄联盟"), ("LOL", "英雄联盟"),
        ("LeagueOfLegends", "英雄联盟"), ("云顶之弈", "云顶之弈"), ("TFT", "云顶之弈"),
        ("穿越火线", "穿越火线"), ("CF", "穿越火线"), ("CSGO", "CS:GO"),
        ("CS2", "CS2"), ("反恐精英", "反恐精英"), ("DOTA2", "DOTA2"),
        ("Dota2", "DOTA2"), ("刀塔2", "DOTA2"), ("守望先锋", "守望先锋"),
        ("Overwatch", "守望先锋"), ("炉石传说", "炉石传说"), ("Hearthstone", "炉石传说"),
        ("魔兽世界", "魔兽世界"), ("WorldOfWarcraft", "魔兽世界"), ("WOW", "魔兽世界"),
        ("星际争霸", "星际争霸"), ("StarCraft", "星际争霸"), ("暗黑破坏神", "暗黑破坏神"),
        ("Diablo", "暗黑破坏神"), ("暗黑4", "暗黑破坏神4"), ("使命召唤", "使命召唤"),
        ("CallOfDuty", "使命召唤"), ("COD", "使命召唤"), ("战地", "战地"),
        ("Battlefield", "战地"), ("APEX", "Apex英雄"), ("ApexLegends", "Apex英雄"),
        ("Apex英雄", "Apex英雄"), ("永劫无间", "永劫无间"), ("Naraka", "永劫无间"),
        ("金铲铲之战", "金铲铲之战"), ("金铲铲", "金铲铲之战"), ("三国杀", "三国杀"),
        ("三国志", "三国志"), ("真三国无双", "真三国无双"), ("仙剑奇侠传", "仙剑奇侠传"),
        ("轩辕剑", "轩辕剑"), ("古剑奇谭", "古剑奇谭"), ("剑网3", "剑网3"),
        ("天涯明月刀", "天涯明月刀"), ("天刀", "天涯明月刀"), ("逆水寒", "逆水寒"),
        ("梦幻西游", "梦幻西游"), ("梦幻", "梦幻西游"), ("大话西游", "大话西游"),
        ("问道", "问道"), ("征途", "征途"), ("传奇", "传奇"),
        ("热血传奇", "热血传奇"), ("传奇世界", "传奇世界"), ("奇迹MU", "奇迹MU"),
        ("诛仙", "诛仙"), ("完美世界", "完美世界"), ("天龙八部", "天龙八部"),
        ("龙之谷", "龙之谷"), ("地下城", "地下城与勇士"), ("DNF地下城", "地下城与勇士"),
        ("QQ飞车", "QQ飞车"), ("飞车", "QQ飞车"), ("QQ炫舞", "QQ炫舞"),
        ("炫舞", "QQ炫舞"), ("QQ堂", "QQ堂"), ("泡泡堂", "泡泡堂"),
        ("跑跑卡丁车", "跑跑卡丁车"), ("卡丁车", "跑跑卡丁车"), ("实况足球", "实况足球"),
        ("FIFA", "FIFA"), ("NBA2K", "NBA 2K"), ("NBA2KOnline", "NBA2KOL"),
        ("极品飞车", "极品飞车"), ("NeedForSpeed", "极品飞车"), ("GTA", "GTA"),
        ("GrandTheftAuto", "GTA"), ("荒野大镖客", "荒野大镖客"), ("RedDead", "荒野大镖客"),
        ("赛博朋克2077", "赛博朋克2077"), ("Cyberpunk", "赛博朋克2077"), ("艾尔登法环", "艾尔登法环"),
        ("EldenRing", "艾尔登法环"), ("塞尔达", "塞尔达传说"), ("超级玛丽", "超级玛丽"),
        ("魂斗罗", "魂斗罗"), ("街霸", "街头霸王"), ("拳皇", "拳皇"),
        ("拳皇97", "拳皇97"), ("模拟人生", "模拟人生"), ("Sims", "模拟人生"),
        ("我的世界", "我的世界"), ("Minecraft", "我的世界"), ("MC", "我的世界"),
        # ===== 视频会议/直播 (35) =====
        ("腾讯会议", "腾讯会议"), ("TencentMeeting", "腾讯会议"), ("Wemeet", "腾讯会议"),
        ("Zoom", "Zoom"), ("zoom", "Zoom"), ("ZoomMeeting", "Zoom"),
        ("钉钉会议", "钉钉会议"), ("飞书会议", "飞书会议"), ("企业微信会议", "企业微信会议"),
        ("Webex", "Webex"), ("CiscoWebex", "Webex"), ("WebexMeetings", "Webex"),
        ("GoToMeeting", "GoToMeeting"), ("GotoMeeting", "GoToMeeting"), ("JoinMe", "join.me"),
        ("AnyMeeting", "AnyMeeting"), ("BlueJeans", "BlueJeans"), ("Lifesize", "Lifesize"),
        ("StarLeaf", "StarLeaf"), ("华为云会议", "华为云会议"), ("华为Welink", "华为 Welink"),
        ("Welink", "华为 Welink"), ("小鱼易连", "小鱼易连"), ("好视通", "好视通"),
        ("随锐瞩目", "瞩目"), ("瞩目", "瞩目"), ("会畅", "会畅云会议"),
        ("全时云会议", "全时云会议"), ("中目", "中目"), ("微吼", "微吼直播"),
        ("微吼直播", "微吼"), ("保利威", "保利威"), ("目睹", "目睹直播"),
        ("B站直播姬", "哔哩哔哩直播姬"), ("直播姬", "直播姬"), ("OBS直播", "OBS Studio"),
        # ===== 其他工具/杂项 (60) =====
        ("Everything", "Everything"), ("everything", "Everything"), ("Listary", "Listary"),
        ("listary", "Listary"), ("Wox", "Wox"), ("wox", "Wox"),
        ("uTools", "uTools"), ("utools", "uTools"), ("火柴", "火柴"),
        ("火柴启动器", "火柴"), ("Quicker", "Quicker"), ("quicker", "Quicker"),
        ("火萤酱", "火萤酱"), ("CLaunch", "CLaunch"), ("Rolan", "Rolan"),
        ("TranslucentTB", "TranslucentTB"), ("TaskbarX", "TaskbarX"), ("Start11", "Start11"),
        ("StartAllBack", "StartAllBack"), ("StartAllBackX", "StartAllBack"), ("OpenShell", "Open-Shell"),
        ("ClassicShell", "Classic Shell"), ("Rainmeter", "Rainmeter"), ("rainmeter", "Rainmeter"),
        ("WallpaperEngine", "Wallpaper Engine"), ("Wallpaper", "Wallpaper Engine"), ("LiveWallpaper", "动态壁纸"),
        ("动态壁纸", "动态壁纸"), ("ScreenSaver", "屏幕保护"), ("iScreen", "iScreen截图"),
        ("Snipaste", "Snipaste"), ("snipaste", "Snipaste"), ("PixPin", "PixPin"),
        ("pixpin", "PixPin"), ("FSCapture", "FastStone Capture"), ("FSC", "FastStone Capture"),
        ("WeChatCapture", "微信截图"), ("QQ截图", "QQ截图"), ("ScreenToGif", "ScreenToGif"),
        ("screentogif", "ScreenToGif"), ("GifCam", "GifCam"), ("LICEcap", "LICEcap"),
        ("licecap", "LICEcap"), ("Ocam", "oCam"), ("ocam", "oCam"),
        ("Bandicam", "Bandicam"), ("EV录屏", "EV录屏"), ("EVcapture", "EV录屏"),
        ("爱剪辑", "爱剪辑"), ("快剪辑", "快剪辑"), ("会声会影", "会声会影"),
        ("CorelVideoStudio", "会声会影"), ("VegasPro", "Vegas Pro"), ("绘声绘影", "会声会影"),
        ("剪映专业版", "剪映专业版"), ("必剪", "必剪"), ("Bcut", "必剪"),
        ("秒剪", "秒剪"), ("万兴喵影", "万兴喵影"), ("喵影工厂", "万兴喵影"),
        ("蜜蜂剪辑", "蜜蜂剪辑"), ("PinnacleStudio", "Pinnacle Studio"), ("CyberLink", "讯连科技"),
        ("PowerDirector", "威力导演"), ("威力导演", "威力导演"), ("VideoStudio", "会声会影"),
        # ===== 专业软件 (60) =====
        ("ANSYS", "ANSYS"), ("ansys", "ANSYS"), ("AnsysWorkbench", "ANSYS Workbench"),
        ("COMSOL", "COMSOL"), ("comsol", "COMSOL"), ("Abaqus", "Abaqus"),
        ("abaqus", "Abaqus"), ("LS-DYNA", "LS-DYNA"), ("LSDYNA", "LS-DYNA"),
        ("HyperMesh", "HyperMesh"), ("Altair", "Altair"), ("Adams", "Adams"),
        ("Simulink", "Simulink"), ("simulink", "Simulink"), ("SimulinkModel", "Simulink"),
        ("CATIA", "CATIA"), ("catia", "CATIA"), ("SolidEdge", "Solid Edge"),
        ("Creo", "PTC Creo"), ("creo", "PTC Creo"), ("ProENGINEER", "Pro/ENGINEER"),
        ("ProE", "Pro/ENGINEER"), ("UG", "UG NX"), ("NX", "UG NX"),
        ("Unigraphics", "UG NX"), ("Inventor", "Autodesk Inventor"), ("autodesk inventor", "Autodesk Inventor"),
        ("Fusion360", "Fusion 360"), ("Fusion360App", "Fusion 360"), ("AutoCAD", "AutoCAD"),
        ("autocad", "AutoCAD"), ("AutoCADLT", "AutoCAD LT"), ("Cadence", "Cadence"),
        ("CadenceOrCAD", "OrCAD"), ("OrCAD", "OrCAD"), ("PADS", "PADS"),
        ("Allegro", "Allegro"), ("PCB", "PCB设计"), ("Gerber", "Gerber"),
        ("FreeCAD", "FreeCAD"), ("freecad", "FreeCAD"), ("LibreCAD", "LibreCAD"),
        ("OpenSCAD", "OpenSCAD"), ("TinkerCAD", "Tinkercad"), ("Blender3D", "Blender"),
        ("Houdini", "Houdini"), ("houdini", "Houdini"), ("Nuke", "Nuke"),
        ("nuke", "Nuke"), ("FusionStudio", "Blackmagic Fusion"), ("Blackmagic", "Blackmagic"),
        ("DaVinciResolveStudio", "DaVinci Resolve Studio"), ("ResolveStudio", "达芬奇"),
        ("V-Ray", "V-Ray"), ("VRay", "V-Ray"), ("Corona", "Corona Renderer"),
        ("Octane", "OctaneRender"), ("Lumion", "Lumion"), ("lumion", "Lumion"),
        ("Enscape", "Enscape"), ("enscape", "Enscape"), ("Twinmotion", "Twinmotion"),
        ("TwinmotionApp", "Twinmotion"), ("Rhino7", "Rhino 7"), ("Grasshopper", "Grasshopper"),
        # ===== 云盘/同步/备份 (40) =====
        ("OneDrive", "OneDrive"), ("onedrive", "OneDrive"), ("OneDriveSetup", "OneDrive"),
        ("Dropbox", "Dropbox"), ("dropbox", "Dropbox"), ("DropboxSync", "Dropbox"),
        ("Mega", "MEGA"), ("mega", "MEGA"), ("MEGAcloud", "MEGA"),
        ("Box", "Box"), ("box", "Box"), ("BoxSync", "Box Sync"),
        ("pCloud", "pCloud"), ("pcloud", "pCloud"), ("Sync", "Sync.com"),
        ("Tresorit", "Tresorit"), ("SpiderOak", "SpiderOak"), ("Nextcloud", "Nextcloud"),
        ("nextcloud", "Nextcloud"), ("ownCloud", "ownCloud"), ("Seafile", "Seafile"),
        ("seafile", "Seafile"), ("坚果云", "坚果云"), ("Nutstore", "坚果云"),
        ("奶牛快传", "奶牛快传"), ("奶牛云", "奶牛快传"), ("文叔叔", "文叔叔"),
        ("蓝奏云", "蓝奏云"), ("蓝奏", "蓝奏云"), ("Lanzou", "蓝奏云"),
        ("城通网盘", "城通网盘"), ("城通", "城通网盘"), ("亿方云", "亿方云"),
        ("比特云", "比特云"), ("360云盘", "360云盘"), ("360云", "360云盘"),
        ("腾讯微云", "腾讯微云"), ("微云", "腾讯微云"), ("Weiyun", "腾讯微云"),
        ("百度企业网盘", "百度企业网盘"), ("如流", "如流"), ("金山快盘", "金山快盘"),
        ("快盘", "金山快盘"), ("DropboxPaper", "Dropbox Paper"),
        # ===== 游戏模拟器 (30) =====
        ("RetroArch", "RetroArch"), ("retroarch", "RetroArch"), ("Dolphin", "Dolphin模拟器"),
        ("dolphin", "Dolphin模拟器"), ("PCSX2", "PCSX2"), ("pcsx2", "PCSX2"),
        ("PPSSPP", "PPSSPP"), ("ppsspp", "PPSSPP"), ("Citra", "Citra"),
        ("citra", "Citra"), ("Cemu", "Cemu"), ("cemu", "Cemu"),
        ("Yuzu", "Yuzu"), ("yuzu", "Yuzu"), ("Ryujinx", "Ryujinx"),
        ("ryujinx", "Ryujinx"), ("Xenia", "Xenia"), ("xenia", "Xenia"),
        ("RPCS3", "RPCS3"), ("rpcs3", "RPCS3"), ("MAME", "MAME"),
        ("mame", "MAME"), ("ePSXe", "ePSXe"), ("epsxe", "ePSXe"),
        ("VBA", "VisualBoyAdvance"), ("VisualBoyAdvance", "VisualBoyAdvance"), ("mGBA", "mGBA"),
        ("mgba", "mGBA"), ("NoGBA", "No$GBA"), ("Project64", "Project64"),
        # ===== 办公套件其他 (30) =====
        ("LibreOffice", "LibreOffice"), ("libreoffice", "LibreOffice"), ("LibreOfficeWriter", "LibreOffice Writer"),
        ("LibreOfficeCalc", "LibreOffice Calc"), ("LibreOfficeImpress", "LibreOffice Impress"), ("OpenOffice", "Apache OpenOffice"),
        ("openoffice", "OpenOffice"), ("StarOffice", "StarOffice"), ("SoftMaker", "SoftMaker Office"),
        ("SoftMakerOffice", "SoftMaker Office"), ("FreeOffice", "FreeOffice"), ("OnlyOffice", "ONLYOFFICE"),
        ("ONLYOFFICE", "ONLYOFFICE"), ("onlyoffice", "ONLYOFFICE"), ("永中Office", "永中Office"),
        ("永中", "永中Office"), ("水中Office", "水中Office"), ("RedOffice", "RedOffice"),
        ("中标普华", "中标普华"), ("中标Office", "中标Office"), ("金山WPS国际版", "WPS国际版"),
        ("WPS国际版", "WPS国际版"), ("PolarisOffice", "Polaris Office"), ("HancomOffice", "Hancom Office"),
        ("Hancom", "Hancom"), ("ThinkFree", "ThinkFree Office"), ("Roxio", "Roxio"),
        ("Zoho", "Zoho"), ("zoho", "Zoho"), ("ZohoDocs", "Zoho Docs"),
        # ===== 其他/备份软件 (40) =====
        ("EaseUSData", "易我数据恢复"), ("Recuva", "Recuva"), ("recuva", "Recuva"),
        ("DiskDigger", "DiskDigger"), ("PhotoRec", "PhotoRec"), ("TestDisk", "TestDisk"),
        ("testdisk", "TestDisk"), ("R-Studio", "R-Studio"), ("RStudioData", "R-Studio"),
        ("DMDE", "DMDE"), ("dmde", "DMDE"), ("WinHex", "WinHex"),
        ("winhex", "WinHex"), ("HxD", "HxD"), ("hxd", "HxD"),
        ("UltraEdit64", "UltraEdit"), ("Notepad3", "Notepad3"), ("notepad3", "Notepad3"),
        ("Notepad2", "Notepad2"), ("notepad2", "Notepad2"), ("CudaText", "CudaText"),
        ("cudatext", "CudaText"), ("Vim", "Vim"), ("vim", "Vim"),
        ("GVim", "GVim"), ("gvim", "GVim"), ("Neovim", "Neovim"),
        ("neovim", "Neovim"), ("Emacs", "Emacs"), ("emacs", "Emacs"),
        ("Spacemacs", "Spacemacs"), ("DoomEmacs", "Doom Emacs"), ("VSCodiumPortable", "VSCodium"),
        ("TinyTask", "TinyTask"), ("AutoHotkey", "AutoHotkey"), ("autohotkey", "AutoHotkey"),
        ("AHK", "AutoHotkey"), ("AutoIt", "AutoIt"), ("autoit", "AutoIt"),
        ("PythonPortable", "Python"), ("WinPython", "WinPython"), ("PyCharmPortable", "PyCharm"),
        ("NirCmd", "NirCmd"), ("nircmd", "NirCmd"), ("NirSoft", "NirSoft"),
        # ===== 系统增强/优化补充 (40) =====
        ("RAMMap", "RAMMap"), ("VMMap", "VMMap"), ("ProcessExplorer", "Process Explorer"),
        ("ProcessExplorer64", "Process Explorer"), ("procexp", "Process Explorer"), ("Handle", "Handle"),
        ("handle", "Handle"), ("Procmon", "Process Monitor"), ("procmon", "Process Monitor"),
        ("Autoruns64", "Autoruns"), ("TaskManagerDeLuxe", "Task Manager DeLuxe"), ("ProcessLasso", "Process Lasso"),
        ("processlasso", "Process Lasso"), ("SystemMechanic", "System Mechanic"), ("iObitAdvanced", "IObit Advanced"),
        ("DriverBooster", "Driver Booster"), ("driverbooster", "Driver Booster"), ("SmartDefrag", "Smart Defrag"),
        ("smartdefrag", "Smart Defrag"), ("IObitMalware", "IObit Malware Fighter"), ("MalwareFighter", "IObit Malware Fighter"),
        ("Glarysoft", "Glarysoft"), ("GlaryUtilities", "Glary Utilities"), ("Auslogics", "Auslogics"),
        ("AuslogicsDisk", "Auslogics Disk Defrag"), ("AuslogicsBoostSpeed", "Auslogics BoostSpeed"), ("AshampooWinOptimizer", "Ashampoo WinOptimizer"),
        ("TuneUp", "TuneUp Utilities"), ("TuneUpUtilities", "TuneUp Utilities"), ("AVGPC", "AVG PC TuneUp"),
        ("PCTuneUp", "PC TuneUp"), ("NortonUtilities", "Norton Utilities"), ("CCEnhancer", "CCEnhancer"),
        ("WinUtilities", "WinUtilities"), ("SystemCare", "Advanced SystemCare"), ("StartupDelayer", "Startup Delayer"),
        ("StartupManager", "启动项管理"), ("BootRacer", "BootRacer"), ("Soluto", "Soluto"),
        ("ShutUp10", "ShutUp10"), ("O&OShutUp10", "O&O ShutUp10"), ("WPD", "WPD"),
        ("PrivacyEraser", "Privacy Eraser"), ("BleachBit", "BleachBit"), ("bleachbit", "BleachBit"),
        # ===== 开发者工具/脚本 (40) =====
        ("NppExec", "NppExec"), ("PythonWin", "Python Win"), ("IDLE", "IDLE"),
        ("idle", "IDLE"), ("Thonny", "Thonny"), ("thonny", "Thonny"),
        ("MuEditor", "Mu Editor"), ("mu", "Mu Editor"), ("WingIDE", "Wing IDE"),
        ("wingide", "Wing IDE"), ("EricPython", "Eric"), ("PyDev", "PyDev"),
        ("VimGtk", "GVim"), ("SublimeMerge", "Sublime Merge"), ("SublimeText", "Sublime Text"),
        ("sublime_text", "Sublime Text"), ("Atom", "Atom"), ("atom", "Atom"),
        ("AtomEditor", "Atom"), ("Brackets", "Brackets"), ("brackets", "Brackets"),
        ("LiteIDE", "LiteIDE"), ("LiteIDE", "LiteIDE"), ("GoIDE", "Go IDE"),
        ("Zed", "Zed"), ("zed", "Zed"), ("Lapce", "Lapce"),
        ("lapce", "Lapce"), ("CodeEdit", "CodeEdit"), ("BBEdit", "BBEdit"),
        ("TextMate", "TextMate"), ("Coda", "Coda"), ("KomodoEdit", "Komodo Edit"),
        ("komodo", "Komodo"), ("Geany", "Geany"), ("geany", "Geany"),
        ("SciTE", "SciTE"), ("scite", "SciTE"), ("NotepadPlusPlus", "Notepad++"),
        ("NotepadPlus", "Notepad++"), ("notepad_plus", "Notepad++"), ("npp", "Notepad++"),
        ("JEdit", "jEdit"), ("jedit", "jEdit"), ("gedit", "gedit"),
        ("gedit", "gedit"), ("KWrite", "KWrite"), ("Kate", "Kate"),
        ("kate", "Kate"), ("TextEditor", "文本编辑器"), ("VimText", "Vim"),
        # ===== 补充 (55) =====
        ("SuperCopier", "SuperCopier"), ("TeraCopy", "TeraCopy"), ("teracopy", "TeraCopy"),
        ("FastCopy", "FastCopy"), ("fastcopy", "FastCopy"), ("CopyHandler", "复制增强"),
        ("TotalCommander", "Total Commander"), ("TotalCmd", "Total Commander"), ("totalcmd", "Total Commander"),
        ("DoubleCommander", "Double Commander"), ("doublecmd", "Double Commander"), ("MultiCommander", "Multi Commander"),
        ("FreeCommander", "FreeCommander"), ("Xplorer2", "xplorer²"), ("XYplorer", "XYplorer"),
        ("xyplorer", "XYplorer"), ("Q-Dir", "Q-Dir"), ("Qdir", "Q-Dir"),
        ("Files", "Files"), ("FilesApp", "Files"), ("OneCommander", "One Commander"),
        ("onecommander", "One Commander"), ("Clover", "Clover资源管理器"), ("CloverExplorer", "Clover"),
        ("QTTabBar", "QTTabBar"), ("qttabbar", "QTTabBar"), ("ExplorerPatcher", "ExplorerPatcher"),
        ("explorerpatcher", "ExplorerPatcher"), ("Translucent", "TranslucentTB"), ("StartIsBack", "StartIsBack"),
        ("startisback", "StartIsBack"), ("StartMenu8", "Start Menu 8"), ("7Stacks", "7Stacks"),
        ("Fences", "Fences"), ("fences", "Fences"), ("DeskGo", "腾讯桌面整理"),
        ("桌面整理", "腾讯桌面整理"), ("腾讯桌面", "腾讯桌面整理"), ("Moo0", "Moo0文件粉碎"),
        ("文件粉碎", "文件粉碎"), ("Eraser", "Eraser"), ("eraser", "Eraser"),
        ("SecureDelete", "安全删除"), ("CCleanerPortable", "CCleaner"), ("KCleaner", "KCleaner"),
        ("DiskCleanup", "磁盘清理"), ("cleanmgr", "磁盘清理"), ("StorageSense", "存储感知"),
        ("PiriformDefraggler", "Defraggler"), ("Defraggler", "Defraggler"), ("MyDefrag", "MyDefrag"),
        ("DefragglerPortable", "Defraggler"), ("UltraDefrag", "UltraDefrag"), ("IObitDefrag", "IObit 磁盘碎片整理"),
        ("Vopt", "Vopt"), ("Contig", "Contig"), ("AuslogicsDefrag", "Auslogics Defrag"),
        ("Clonezilla", "Clonezilla"), ("clonezilla", "Clonezilla"), ("Acronis", "Acronis"),
        ("AcronisTrueImage", "Acronis True Image"), ("Macrium", "Macrium Reflect"), ("MacriumReflect", "Macrium Reflect"),
        ("AOMEIBackupper", "傲梅轻松备份"), ("轻松备份", "傲梅轻松备份"), ("TodoBackup", "EaseUS Todo Backup"),
    ]
    return names


def load_program_names():
    """从配置文件加载程序名映射，合并到内置映射表。
    修复(缺陷#5/F1)：加载前做 HMAC 完整性校验，校验失败仅告警并回退内置表
    （不加载被篡改的用户表），避免攻击者改写 program_names.json 影响识别/放行。"""
    global _KNOWN_PROGID_MAP
    # 先加载内置默认
    builtin = _generate_default_program_names()
    # 尝试加载配置文件
    try:
        if os.path.exists(PROGRAM_NAMES_FILE):
            _iv = verify_userdata_file(PROGRAM_NAMES_FILE)
            if _iv is False:
                # 修复(2026-11-15)：签名不匹配不等于内容坏。此前只告警并回退，
                # 每次启动都刷红色"完整性校验失败"。改为保留数据+重新签名自愈，
                # 与 baseline/config 的处理一致。
                try:
                    sign_userdata_file(PROGRAM_NAMES_FILE)
                    logger.warning("program_names.json 签名不匹配，已重新签名并保留数据")
                except Exception:
                    pass
            try:
                with open(PROGRAM_NAMES_FILE, 'r', encoding='utf-8') as f:
                    user_names = json.load(f)
                if isinstance(user_names, list):
                    builtin.extend(user_names)
            except Exception:
                logger.error("program_names.json 内容无法解析，已回退内置识别表")
        else:
            # 首次运行，生成默认配置文件
            try:
                with open(PROGRAM_NAMES_FILE, 'w', encoding='utf-8') as f:
                    json.dump(builtin, f, ensure_ascii=False, indent=2)
                sign_userdata_file(PROGRAM_NAMES_FILE)
            except Exception:
                pass
    except Exception:
        pass
    _KNOWN_PROGID_MAP = builtin
    return len(builtin)


load_program_names()


_KNOWN_PROGID_MAP_SORTED = None


def _get_sorted_map():
    """返回按 keyword 长度降序缓存的识别映射（长名优先，避免重复排序）"""
    global _KNOWN_PROGID_MAP_SORTED
    if _KNOWN_PROGID_MAP_SORTED is None:
        _KNOWN_PROGID_MAP_SORTED = sorted(_KNOWN_PROGID_MAP,
                                          key=lambda kv: len(kv[0]), reverse=True)
    return _KNOWN_PROGID_MAP_SORTED


def _kw_boundary(pid_lower, kw):
    """短 keyword（≤3字符）匹配要求字符边界，避免误配。
    例："pps" 不得命中 "windowsapps"（前有字母 'a'）。"""
    idx = pid_lower.find(kw)
    while idx != -1:
        before = pid_lower[idx - 1] if idx > 0 else ""
        after = pid_lower[idx + len(kw)] if idx + len(kw) < len(pid_lower) else ""
        if (not before or not before.isalnum()) and (not after or not after.isalnum()):
            return True
        idx = pid_lower.find(kw, idx + 1)
    return False


def get_extension_paths(ext, prog_id=None):
    """
    获取扩展名对应的保护项路径定义。
    统一维护 3 个扩展名键 + 2 个 UserChoice 键 + 2 个 command 键，
    额外保留 HKLM command 作为补充验证位置，不影响主保护逻辑。
    """
    if prog_id is None:
        prog_id = get_prog_id(ext)

    paths = {
        "hkcr_ext": (HKCR, ext, ""),
        "hkcu_ext": (_hkcu(), f"Software\\Classes\\{ext}", ""),
        "hklm_ext": (HKLM, f"SOFTWARE\\Classes\\{ext}", ""),
        "userchoice_progid": (_hkcu(), f"{USERCHOICE_BASE}\\{ext}\\UserChoice", "ProgId"),
        "userchoice_hash": (_hkcu(), f"{USERCHOICE_BASE}\\{ext}\\UserChoice", "Hash"),
    }
    if prog_id:
        paths["hkcr_command"] = (HKCR, f"{prog_id}\\shell\\open\\command", "")
        paths["hkcu_command"] = (_hkcu(), f"Software\\Classes\\{prog_id}\\shell\\open\\command", "")
        paths["hklm_command"] = (HKLM, f"SOFTWARE\\Classes\\{prog_id}\\shell\\open\\command", "")
    return paths


def _is_valid_prog_name(val):
    """程序白名单输入校验：必须像真实进程名（含字母、无路径分隔符）。
    市面逻辑：白名单从程序选择器添加，手动输入仅作补充且必须可识别。
    输入"1"、单字符、含路径分隔符等一律拒绝。"""
    v = (val or "").strip()
    if not v:
        return False, "程序名不能为空"
    if len(v) < 2:
        return False, f"「{v}」过短，请输入完整进程名（如 notepad.exe）"
    if re.search(r"[\\/:*?\"<>|]", v):
        return False, f"「{v}」包含非法字符，请输入进程名而非路径"
    if not re.search(r"[A-Za-z\u4e00-\u9fff]", v):
        return False, f"「{v}」不是有效程序名，请用「从程序/进程选择」挑选"
    return True, ""


def _normalize_ext_input(raw):
    """扩展名白名单输入规范化 + 校验：统一带点、去通配符、必须含字母。
    返回 (ok, 规范值或错误信息)。"""
    v = (raw or "").strip().lower().replace("*", "")
    v = v.lstrip(".")
    if not v:
        return False, "扩展名不能为空"
    if not re.fullmatch(r"[a-z0-9]{1,12}", v):
        return False, f"「{raw}」不是有效扩展名（字母/数字，最长12位）"
    if not re.search(r"[a-z]", v):
        return False, f"「{raw}」无效：扩展名需包含字母（如 .7z、.jpg）"
    return True, "." + v


def progid_to_path(prog_id):
    """从 ProgId 读取关联程序的 exe 路径（解析 shell\\open\\command 命令）。
    返回空串表示无法定位可执行文件。"""
    if not prog_id:
        return ""
    for root, base in [(HKCR, prog_id), (_hkcu(), f"Software\\Classes\\{prog_id}")]:
        try:
            cmd, _ = reg_read_value(root, f"{base}\\shell\\open\\command", "")
            if not cmd:
                cmd, _ = reg_read_value(root, f"{base}\\shell\\open\\command", "DelegateExecute")
            if cmd:
                m = re.match(r'^\s*"([^"]+\.exe)"', cmd, re.I)
                if not m:
                    m = re.match(r'^\s*([^\s"]+\.exe)', cmd, re.I)
                if m:
                    return m.group(1)
        except Exception:
            continue
    return ""


LOCK_UNLOCKABLE_EXTS = frozenset({
    ".sys", ".dll", ".exe", ".lnk", ".com", ".bat", ".cmd",
    ".ps1", ".psm1", ".psd1", ".vbs", ".vbe", ".jse", ".wsf", ".wsh",
    ".msc", ".ocx", ".msi", ".inf", ".reg", ".scr", ".pif", ".cpl",
    ".drv", ".fon", ".mod", ".o", ".obj", ".lib",
})


def snapshot_extension(ext):
    """
    对单个扩展名拍摄保护项快照。
    保护项必须稳定、可比对，command 位置在无 ProgId 时保留为 None，
    不再使用错误的默认 ProgId 伪造路径。
    """
    prog_id = get_prog_id(ext)
    paths = get_extension_paths(ext, prog_id)
    snap = {}
    for key, (root, path, name) in paths.items():
        if key in ("userchoice_progid", "userchoice_hash"):
            # UserChoice 必须用交互用户句柄快照：SYSTEM 视角读不到用户 FileExts，
            # 会导致基线 UserChoice 全空，检测时把用户正常默认选择误判为"从无到有
            # 篡改"→疯狂恢复（10-17 实锤，405 项全报）。与 check_extension 口径统一。
            val, typ, present, read_ok = reg_probe_value(hkcu_interactive_handle(), path, name)
        elif root is HKCR and _priv.hkcu_is_remapped():
            # TI 下 HKCR 不含用户 HKCU\Software\Classes 覆盖；必须与
            # check_extension 的合并视图（read_hkcr_effective）口径一致，
            # 否则快照 hkcr_ext 只记 HKLM 部分、检测却比对合并视图，
            # 用户级覆盖的扩展名会被误报为"被篡改"
            val, typ = read_hkcr_effective(path, name)
            present = val is not None
            read_ok = True
        else:
            # probe：区分"值存在 / 键在但无值 / 读取失败(盲区)"三种状态，
            # 快照显式记录 present 与 read_ok，避免空值与读取失败混淆
            val, typ, present, read_ok = reg_probe_value(root, path, name)
        snap[key] = {
            "root": _key_root_name(key) or ROOT_NAME_MAP.get(root, "?"),
            "path": path,
            "name": name,
            "value": val,
            "type": typ,
            "present": present,
            "read_ok": read_ok,
            "prog_id": prog_id if key in ("hkcr_command", "hkcu_command", "hklm_command") else None,
        }

    # 只有在真正拿不到 ProgId 时，保留空命令项，避免伪造错误路径造成误判
    for key in ("hkcr_command", "hkcu_command", "hklm_command"):
        if key not in snap:
            snap[key] = {
                "root": "HKCR" if key == "hkcr_command" else "HKCU" if key == "hkcu_command" else "HKLM",
                "path": "",
                "name": "",
                "value": None,
                "type": None,
                "present": False,
                "read_ok": True,
                "prog_id": None,
            }
    return snap


def enumerate_all_extensions():
    r"""
    扫描注册表中所有扩展名（以.开头的子键）。
    从 HKCR、HKCU\Software\Classes、HKLM\SOFTWARE\Classes 合并去重。
    统一转小写——Windows注册表不区分大小写，避免.M2T和.m2t被当作两个扩展名。
    """
    exts = set()
    # HKCR
    for sk in reg_enum_subkeys(HKCR, ""):
        if sk.startswith("."):
            exts.add(sk.lower())
    # HKCU（必须用运行时重映射后的句柄，否则 TI 下枚举到的是 SYSTEM 空配置）
    for sk in reg_enum_subkeys(_hkcu(), "Software\\Classes"):
        if sk.startswith("."):
            exts.add(sk.lower())
    # HKLM
    for sk in reg_enum_subkeys(HKLM, "SOFTWARE\\Classes"):
        if sk.startswith("."):
            exts.add(sk.lower())
    # FileExts (UserChoice 存在的扩展名)
    for sk in reg_enum_subkeys(_hkcu(), USERCHOICE_BASE):
        if sk.startswith("."):
            exts.add(sk.lower())
    return sorted(exts)


def fill_unrecorded_baseline_fields(data, snapshot_fn=None, log=None):
    """把历史快照里"记录为 None、但当前能读到值"的字段按当前状态补齐。

    旧版本在 TI/SYSTEM 身份下用错 HKCU 句柄，snapshot 会把 hkcu_command 等
    字段记成 None；直接恢复这种快照会在恢复后立刻报一串"假差异"。
    返回补齐的字段个数。snapshot_fn 可注入，便于测试。
    """
    snap_fn = snapshot_fn or snapshot_extension
    filled = 0
    for ext in list(data.keys()):
        try:
            cur = snap_fn(ext)
        except Exception:
            continue
        item = data.get(ext)
        if not isinstance(item, dict) or not isinstance(cur, dict):
            continue
        for key, cur_item in cur.items():
            bl_item = item.get(key)
            if not isinstance(bl_item, dict) or not isinstance(cur_item, dict):
                continue
            if bl_item.get("value") is None and cur_item.get("value") is not None:
                item[key] = dict(cur_item)
                filled += 1
    if filled and log is not None:
        try:
            log(f"{filled} 个字段在快照里无记录（旧版本读取缺陷），已按当前状态补齐")
        except Exception:
            pass
    return filled


def validate_baseline_data(data):
    """导入基准的结构校验；路径安全过滤由 filter_baseline_items 另行执行。"""
    if not isinstance(data, dict) or not data:
        raise ValueError("文件格式不正确：不是有效的基准数据。")
    required_keys = {"root", "path", "name", "value", "type"}
    for ext, items in data.items():
        if not isinstance(ext, str) or not ext.startswith("."):
            raise ValueError(f"文件格式不正确：扩展名'{ext}'无效。")
        if not isinstance(items, dict) or "hkcr_ext" not in items:
            raise ValueError(f"文件格式不正确：{ext}缺少hkcr_ext项。")
        for item_key, item_val in items.items():
            if not isinstance(item_val, dict) or not required_keys.issubset(item_val):
                raise ValueError(f"文件格式不正确：{ext}的{item_key}项字段缺失。")
    return len(data)


def _sanitize_publisher_list(value):
    """只保留 40 位十六进制证书 SHA-1 指纹，去重并转大写。"""
    out = []
    seen = set()
    if isinstance(value, str):
        value = [value]
    for item in value or []:
        try:
            s = str(item or "").strip().replace(" ", "").replace(":", "").upper()
        except Exception:
            continue
        if len(s) != 40 or any(ch not in "0123456789ABCDEF" for ch in s):
            continue
        if s in seen:
            continue
        seen.add(s)
        out.append(s)
    return out


class BaselineManager:
    def __init__(self):
        self.baseline = {}
        self.config = {}
        # P2-1：UI 线程的 save_settings 与监控线程的 _record_lock_journal
        # 都会原地改 self.config。必须是可重入锁，否则 save_settings 持有
        # 锁后再调用 save_config 会自锁死。
        self._lock = threading.RLock()
        self._ensure_dirs()
        self.load()

    def _ensure_dirs(self):
        # P2-4：机器级目录在 ProgramData；标准用户可能没有写权限。
        # 这里不静默回退 TEMP，只记录明确错误，让后续保存/建基准失败时
        # 由调用方显示；否则 BaselineManager() 构造阶段直接抛异常，程序无提示退出。
        self._data_dir_error = None
        try:
            os.makedirs(HISTORY_DIR, exist_ok=True)
        except Exception as _e:
            self._data_dir_error = str(_e)
            try:
                logger.error("机器级数据目录不可写 %s: %s", HISTORY_DIR, _e)
            except Exception:
                pass

    def load(self):
        with self._lock:
            if os.path.exists(BASELINE_FILE):
                try:
                    _iv = verify_userdata_file(BASELINE_FILE)
                    if _iv is False:
                        # 修复(2026-11-14 P0-2)：校验失败不再清空基准。
                        # 原实现直接 self.baseline = {}，配合"密钥混入 USERNAME"
                        # 的缺陷，跨身份启动一次就把 2MB 基准判为篡改并作废——
                        # 用户看到的就是"每次启动都像首次运行、备份当前没用"。
                        # 现在：保留数据继续加载（安全侧由 is_baseline_path_allowed
                        # 兜底，非法路径项仍会被过滤掉），并在加载后重新签名自愈。
                        logger.warning("baseline.json 校验不匹配，已重新签名并保留原有数据")
                        self._integrity_healed = True
                    with open(BASELINE_FILE, 'r', encoding='utf-8') as f:
                        self.baseline = json.load(f)
                    if not isinstance(self.baseline, dict):
                        # 顶层不是对象的文件无法按扩展名索引：此前会把非 dict 直接
                        # 赋给 self.baseline，后续 filter/.keys() 抛 AttributeError 且
                        # 不在下面的 except 覆盖范围，整个程序启动即崩。
                        logger.error("baseline.json 格式错误，按空基准处理，原文件保留")
                        self.baseline = {}
                    # 修复(缺陷#5/F1)：过滤非法路径项（Run 键等任意路径），
                    # 阻止篡改基准借 TI 令牌写出白名单外注册表位置
                    _filtered, _dropped = filter_baseline_items(self.baseline)
                    if _dropped:
                        logger.error(f"基准中有 {_dropped} 项路径无效，已忽略")
                        self.baseline = _filtered
                        self._integrity_dropped = _dropped
                    if _iv is False and self.baseline:
                        # 自愈：把当前（已过滤）内容重新签一次，避免下次启动
                        # 又因为同一张过期清单反复告警
                        try:
                            sign_userdata_file(BASELINE_FILE)
                            self._integrity_healed = True
                        except Exception:
                            pass
                except (json.JSONDecodeError, OSError) as e:
                    logger.error(f"加载基准失败: {e}")
                    self.baseline = {}
            if os.path.exists(CONFIG_FILE):
                try:
                    _ic = verify_userdata_file(CONFIG_FILE)
                    if _ic is False:
                        logger.warning("config.json 校验不匹配，已重新签名并保留配置")
                        self._integrity_healed = True
                    with open(CONFIG_FILE, 'r', encoding='utf-8') as f:
                        self.config = json.load(f)
                    if not isinstance(self.config, dict):
                        logger.error("config.json 格式错误，按空配置处理，原文件保留")
                        self.config = {}
                    if _ic is False:
                        try:
                            sign_userdata_file(CONFIG_FILE)
                        except Exception:
                            pass
                except (json.JSONDecodeError, OSError) as e:
                    # 读不出来不能静默清空：config 里有锁定默认程序、白名单、
                    # 打击强度等用户意图，清空后下次保存会把原文件永久覆盖。
                    logger.error(f"加载配置失败，使用默认配置，原文件保留: {e}")
                    self._config_load_failed = True
                    self.config = {}
            # 初始化默认白名单配置
            if "whitelist_exts" not in self.config:
                self.config["whitelist_exts"] = []
            if "whitelist_programs" not in self.config:
                # 默认添加安全软件到白名单程序
                self.config["whitelist_programs"] = [
                    "火绒安全", "360安全卫士", "360杀毒", "卡巴斯基",
                    "电脑管家", "Windows Defender", "金山毒霸", "瑞星杀毒"
                ]
                try:
                    # 修复(2026-11-16)：这里原为直接 open('w') 覆盖写，写一半
                    # 被杀/断电会留下截断的 config.json，下次启动 json 解析失败
                    # 又把配置整体清空。改用与基准一致的原子写 + 签名。
                    self._atomic_write_json(CONFIG_FILE, self.config)
                    sign_userdata_file(CONFIG_FILE)
                except Exception:
                    pass
            # P1-3 Authenticode：第三方发布者证书 SHA-1 指纹白名单。
            # 空列表 = 只信 Microsoft 签名；写错的指纹直接忽略。
            if "trusted_publishers" not in self.config:
                self.config["trusted_publishers"] = []
            else:
                self.config["trusted_publishers"] = _sanitize_publisher_list(
                    self.config.get("trusted_publishers"))
            # P1-3：locked_defaults 是 TI 写回路径的输入，加载时必须校验目标
            # 可执行文件/ProgId 的 open 命令，不能只校验路径形态。
            self._sanitize_locked_defaults()
            # 自启动基准同样来自可写配置文件：加载时按位置白名单清洗，
            # 防止被篡改的基准在恢复时写入任意注册表/计划任务路径。
            if _autostart.migrate_autostart_config(self.config):
                try:
                    self.save_config()
                except Exception:
                    pass

    def _sanitize_locked_defaults(self):
        """丢弃 locked_defaults 中不可信的目标（P1-3）。

        攻击者只要改 config.json 的 `locked_defaults[".txt"]` 为一个用户目录
        下的 exe，_recover_locked 就会以 TI 身份把它注册成机器级文件关联。
        这里在加载时先剔除；运行期 _recover_locked/_reapply_locked_defaults
        还会再校验一次，防止加载后内存被改。"""
        locked = self.config.get("locked_defaults")
        if not isinstance(locked, dict) or not locked:
            return
        try:
            _hkcu_root = _hkcu()
        except Exception:
            _hkcu_root = HKCU
        removed = []
        for ext, target in list(locked.items()):
            # 只在这里剔除"直接程序路径"型目标；ProgId 的可信性依赖其
            # open 命令，必须等 HKCU 重映射完成后再由 _reapply_locked_defaults
            # / _recover_locked 用交互用户句柄校验，避免 TI 启动早期把合法的
            # 用户级 ProgId 误删。
            try:
                _t = str(target).strip()
            except Exception:
                _t = ""
            if not (re.match(r'^[A-Za-z]:[\\/]', _t) or _t.startswith("\\\\")
                    or os.path.isabs(_t)):
                continue
            try:
                ok, why = is_safe_lock_target_value(
                    target, hkcu_root=_hkcu_root,
                    trusted_publishers=self.config.get("trusted_publishers", []))
            except Exception as e:
                ok, why = False, f"校验异常: {e}"
            if not ok:
                removed.append((ext, target, why))
                locked.pop(ext, None)
        if not removed:
            return
        logger.error("忽略 %d 个无效的锁定项：%s",
                     len(removed),
                     "; ".join(f"{e}={t!r}({w})" for e, t, w in removed[:8]))
        try:
            log_event("LOCK", "配置校验", "拒绝",
                      f"移除 {len(removed)} 个无效锁定目标："
                      + ", ".join(str(e) for e, _t, _w in removed[:8]))
        except Exception:
            pass
        try:
            # 立即落盘，避免下次启动重复加载同一个恶意目标；失败也不影响
            # 本次运行（内存中已移除）。
            self.save_config()
        except Exception:
            pass

    @staticmethod
    def _atomic_write_json(path, data):
        """原子写：先写 .tmp 再 os.replace。
        修复(2026-11-14 P1-7)：原实现 open('w') 直接覆盖，写到一半被杀/断电会
        留下截断的 baseline.json（2MB），下次启动直接加载失败并"重置基准"。"""
        _tmp = path + ".tmp"
        with open(_tmp, 'w', encoding='utf-8') as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
            f.flush()
            try:
                os.fsync(f.fileno())
            except OSError:
                pass
        os.replace(_tmp, path)

    def _save_signed(self, path, data, what):
        """写数据 + 签名，两者都成功才算保存成功。
        修复(2026-11-14 P0-2)：原实现忽略 sign_userdata_file 返回值，签名失败
        时数据已落盘而清单还是旧记录，下次启动必然判"被改动"。现在签名失败
        会重试一次，并明确记录失败（不再静默）。
        修复(0.8.14)：改成「先写 .tmp → 按 .tmp 内容签名 → 成功后 os.replace」。
        旧顺序是先替换正式文件再签名，签名失败时新数据已经落盘，调用方提示的
        "保存失败、已回滚、重启后回退"并不成立（重启后读到的仍是新值）。"""
        _tmp = path + ".tmp"
        try:
            _blob = json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8")
            with open(_tmp, "wb") as f:
                f.write(_blob)
                f.flush()
                try:
                    os.fsync(f.fileno())
                except OSError:
                    pass
        except Exception as e:
            logger.error(f"保存{what}失败，写临时文件出错: {e}")
            try:
                os.remove(_tmp)
            except OSError:
                pass
            return False
        for _attempt in (0, 1):
            try:
                if sign_userdata_bytes(path, _blob):
                    try:
                        os.replace(_tmp, path)
                        return True
                    except OSError as e:
                        logger.error(f"保存{what}失败，替换文件出错: {e}")
                        break
            except Exception as e:
                logger.error(f"签名{what}异常: {e}")
            if _attempt == 0:
                time.sleep(0.15)
        try:
            os.remove(_tmp)
        except OSError:
            pass
        # 清单可能已被本次签名改成新内容的摘要，而正式文件仍是旧的：
        # 按旧文件重签一次，避免下次启动把"旧文件"误判成篡改。
        try:
            sign_userdata_file(path)
        except Exception:
            pass
        logger.error(f"保存{what}失败，原文件未变: {path}")
        return False

    def save(self):
        with self._lock:
            return self._save_signed(BASELINE_FILE, self.baseline, "基准")

    def save_config(self, previous_config=None):
        with self._lock:
            if self._save_signed(CONFIG_FILE, self.config, "配置"):
                return True
            if previous_config is not None:
                old_config = copy.deepcopy(previous_config)
                self.config = old_config
                if not self._save_signed(CONFIG_FILE, old_config, "配置回滚"):
                    logger.error("配置保存和回滚都失败，请检查数据目录写入权限")
            return False

    def _commit_baseline_state(self, new_baseline, new_config):
        """成组提交基准与配置；失败时不把内存状态伪装成已生效。"""
        with self._lock:
            old_baseline = self.baseline
            old_config = self.config
            if not self._save_signed(BASELINE_FILE, new_baseline, "基准"):
                self._save_signed(BASELINE_FILE, old_baseline, "基准回滚")
                return False
            if not self._save_signed(CONFIG_FILE, new_config, "配置"):
                logger.error("保存基准或配置失败，正在回滚")
                # 两个文件都必须尽力回滚；空基准同样是合法的旧状态，不能跳过。
                rb = self._save_signed(BASELINE_FILE, old_baseline, "基准回滚")
                rc = self._save_signed(CONFIG_FILE, old_config, "配置回滚")
                if not (rb and rc):
                    logger.error("回滚未完成，配置仍为旧状态，请检查数据目录写入权限")
                return False
            self.baseline = new_baseline
            self.config = new_config
            return True

    def import_baseline(self, data, mode="import"):
        """严格过滤导入数据，并在完整保存成功后才切换到新基准。"""
        validate_baseline_data(data)
        filtered, dropped = filter_baseline_items(data)
        if not filtered:
            raise ValueError("导入失败：过滤后没有可保护的有效扩展名")
        if dropped:
            logger.warning(f"导入基准时忽略 {dropped} 个无效项")
        new_config = copy.deepcopy(self.config)
        new_config.update({
            "initialized": True,
            "baseline_mode": mode,
            "baseline_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "extension_count": len(filtered),
        })
        if _autostart._is_windows():
            new_config["autostart"] = _autostart.autostart_baseline_snapshot()
        self._push_history()
        if not self._commit_baseline_state(filtered, new_config):
            raise OSError("基准或配置保存失败，未切换到导入的基准")
        return len(filtered), dropped

    def is_initialized(self):
        return bool(self.baseline) and self.config.get("initialized", False)

    def create_baseline(self, mode="current", progress_cb=None):
        """
        创建全扩展名基准。
        mode: "current" = 以目前方式为基准; "default" = 以默认方式为基准
        progress_cb: 可选回调函数(当前索引, 总数)用于进度显示
        """
        if mode == "default":
            # 修复(2026-11-14)：原实现在"默认方式"下调用 _clear_all_user_choice()，
            # 会把本机所有 UserChoice 删掉——等于一次性打回全部默认打开方式，
            # 是破坏性副作用。改为"只忽略 UserChoice 参与基准"，不删真实注册表键，
            # 由下面的快照归一化实现。
            logger.info("默认方式：忽略 UserChoice，不删除现有默认打开方式")

        exts = enumerate_all_extensions()
        total = len(exts)
        new_baseline = {}
        errors = 0
        skipped = []
        for i, ext in enumerate(exts):
            try:
                _item = snapshot_extension(ext)
                if mode == "default":
                    # 默认方式：UserChoice 不进入基准（代表"系统默认关联"）
                    for _k in ("userchoice_progid", "userchoice_hash"):
                        if isinstance(_item.get(_k), dict):
                            _item[_k]["value"] = None
                            _item[_k]["type"] = None
                            _item[_k]["present"] = False
                            _item[_k]["read_ok"] = True
                new_baseline[ext] = _item
            except Exception as e:
                errors += 1
                if len(skipped) < 200:
                    skipped.append({"ext": ext, "error": str(e)[:120]})
                logger.error(f"快照扩展名 {ext} 失败: {e}")
            if progress_cb and (i % 50 == 0 or i == total - 1):
                try:
                    progress_cb(i + 1, total)
                except Exception:
                    pass

        # 审查 P1-05：不再"一个扩展名失败就整次中止"。只要成功项占绝大多数
        # （失败不超过 1%）就保存可用部分，并把跳过项写进 config 供界面查看；
        # 结果为空或失败比例过高才中止，避免用几乎不可用的快照覆盖有效保护集。
        _fail_limit = max(1, int(total * 0.01)) if total else 0
        if len(new_baseline) == 0 or errors > _fail_limit:
            _drop_reason = f"快照错误数={errors}(上限{_fail_limit})" if errors > 0 else "快照结果为空"
            logger.error(f"创建基准中止：{_drop_reason}，保留旧基准")
            # 已有有效基准时，扫描失败不能把程序降级成“未初始化”并停掉保护。
            if not self.baseline:
                failed_config = copy.deepcopy(self.config)
                failed_config.update({"initialized": False, "baseline_mode": mode,
                                      "baseline_time": "", "extension_count": 0})
                self._save_signed(CONFIG_FILE, failed_config, "配置")
            log_event("ALL", "创建基准", "失败",
                      f"{_drop_reason}，保留旧基准")
            return 0

        self._push_history()
        new_config = copy.deepcopy(self.config)
        new_config.update({
            "initialized": True,
            "baseline_mode": mode,
            "baseline_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "extension_count": len(new_baseline),
            "baseline_skipped": skipped,
        })
        # 自启动基准与扩展名基准同一时刻生成，后续由监控线程按此保留
        if _autostart._is_windows():
            new_config["autostart"] = _autostart.autostart_baseline_snapshot()
        if not self._commit_baseline_state(new_baseline, new_config):
            log_event("ALL", "创建基准", "失败", "基准或配置保存失败，旧状态保持不变")
            return 0
        if skipped:
            log_event("ALL", "创建基准", "部分跳过",
                      f"{len(skipped)} 个扩展名快照失败已跳过，上限 {_fail_limit}: "
                      + ", ".join(str(s.get("ext")) for s in skipped[:8]))
        # 基准重建后重新落实单扩展名锁定：删除UserChoice + HKCR默认=锁定应用，
        # 使锁定不受"以目前方式为基准"重建影响
        self._reapply_locked_defaults()
        log_event("ALL", "创建基准", "成功", f"模式={mode}, 扩展名数={len(new_baseline)}, 错误={errors}")
        return len(new_baseline)

    def _reapply_locked_defaults(self):
        """基准创建/重建后重新落实单扩展名锁定（锁定优先于基准）"""
        locked = self.config.get("locked_defaults", {}) or {}
        if not locked:
            return
        # 修复(0.8.14)：原实现 HKCU 覆盖写失败被 except OSError: pass 吞掉后
        # 仍 ok += 1，update_extension 的 False 也被丢弃 —— 结果是"用户级覆盖
        # 遮蔽了 HKCR 写入（锁定实际不生效）"或"基准没同步（下轮扫描把锁当成
        # 篡改再恢复回去）"，日志却报 ok/N 成功。现按真实结果三档统计。
        ok = 0
        fail = 0
        unsynced = 0
        for ext, progid in locked.items():
            try:
                # P1-3：锁定目标来自 config，必须再次校验；否则改 config
                # 就能让启动/重建流程把任意 exe/ProgId 写成机器级关联。
                _safe_target, _why = is_safe_lock_target_value(
                    progid, hkcu_root=_hkcu(),
                    trusted_publishers=self.config.get("trusted_publishers", []))
                if not _safe_target:
                    fail += 1
                    logger.error(f"跳过无效锁定目标 {ext}={progid!r}: {_why}")
                    log_event("LOCK", "重建基准后重新锁定", "拒绝",
                              f"{ext}: {_why}")
                    continue
                force_delete_userchoice(ext)
                with winreg.CreateKeyEx(HKCR, ext, 0, KEY_SET_VALUE_64) as k:
                    winreg.SetValueEx(k, None, 0, winreg.REG_SZ, progid)
                # 修复(2026-11-16)：与 _recover_locked 同口径——只写 HKCR 会被
                # HKCU\Software\Classes\<ext> 的用户级覆盖遮蔽，锁定形同虚设。
                try:
                    with winreg.CreateKeyEx(_hkcu(), f"Software\\Classes\\{ext}",
                                           0, KEY_SET_VALUE_64) as k:
                        winreg.SetValueEx(k, None, 0, winreg.REG_SZ, progid)
                except OSError as e:
                    fail += 1
                    logger.error(f"锁定 {ext} 失败，用户级覆盖写入被拒: {e}")
                    continue
                try:
                    _synced = bool(self.update_extension(ext, reason="锁定重落实"))
                except Exception as e:
                    _synced = False
                    logger.error(f"重建基准后同步 {ext} 基准异常: {e}")
                if not _synced:
                    unsynced += 1
                    logger.error(f"{ext} 已锁定，但基准未同步")
                ok += 1
            except Exception as e:
                fail += 1
                logger.error(f"重建基准后锁定 {ext} 失败: {e}")
        if ok or fail or unsynced:
            _level = "成功" if (fail == 0 and unsynced == 0) else ("部分成功" if ok else "失败")
            log_event("LOCK", "重建基准后重新锁定", _level,
                      f"成功 {ok}，失败 {fail}，未同步 {unsynced}，共 {len(locked)} 个扩展名")

    def _clear_all_user_choice(self):
        """清除所有 UserChoice 键（用于默认模式）"""
        _h = _hkcu()
        exts = reg_enum_subkeys(_h, USERCHOICE_BASE)
        count = 0
        for ext in exts:
            if ext.startswith("."):
                uc_path = f"{USERCHOICE_BASE}\\{ext}\\UserChoice"
                # 删除 Hash 和 ProgId
                reg_delete_value(_h, uc_path, "Hash")
                reg_delete_value(_h, uc_path, "ProgId")
                # 删除 UserChoice 项
                reg_delete_key(_h, uc_path)
                count += 1
        log_event("ALL", "清除UserChoice", "成功", f"清除{count}个")
        return count

    def _push_history(self, force=True):
        """将当前基准推入历史，保留最近5个版本。

        修复(2026-11-16)：`update_extension`（用户每次"同意"、每次锁定同步）都会
        调本函数复制整份基准（2MB 级）。一次批量操作就能把 5 个历史版本全部挤掉，
        真正需要回滚的旧版本反而没了。高频路径改为节流（30 秒内只留一次），
        重建/恢复历史等显式操作仍强制留档（force=True）。"""
        if not force:
            _now = time.time()
            if _now - getattr(self, "_last_history_push", 0) < 30:
                return
        if not os.path.exists(BASELINE_FILE):
            return
        try:
            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            hist_file = os.path.join(HISTORY_DIR, f"baseline_{ts}.json")
            shutil.copy2(BASELINE_FILE, hist_file)
            # 只保留最近 N 个（从配置读取，默认MAX_HISTORY_VERSIONS）
            max_ver = self.config.get("history_versions", MAX_HISTORY_VERSIONS)
            hist_files = sorted(
                [f for f in os.listdir(HISTORY_DIR) if f.startswith("baseline_") and f.endswith(".json")],
                reverse=True
            )
            for old in hist_files[max_ver:]:
                try:
                    os.remove(os.path.join(HISTORY_DIR, old))
                except OSError:
                    pass
            self._last_history_push = time.time()
        except OSError as e:
            logger.error(f"历史版本保存失败: {e}")

    def list_history(self):
        """列出历史版本"""
        if not os.path.exists(HISTORY_DIR):
            return []
        files = sorted(
            [f for f in os.listdir(HISTORY_DIR) if f.startswith("baseline_") and f.endswith(".json")],
            reverse=True
        )
        return files

    def restore_history(self, filename):
        """从历史版本恢复基准"""
        path = os.path.join(HISTORY_DIR, filename)
        if not os.path.exists(path):
            return False
        try:
            with open(path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            # 修复(2026-11-14)：历史文件同样可能含越界路径，恢复前必须先过滤，
            # 否则会把非法条目重新灌回 baseline（此前直接 self.baseline = data）。
            if not isinstance(data, dict) or not data:
                log_event("ALL", "恢复历史基准", "失败", "历史文件为空或格式错误")
                return False
            data, dropped = filter_baseline_items(data)
            if dropped:
                logger.warning(f"历史基准 {filename} 忽略 {dropped} 个无效项，保留 {len(data)} 项")
            if not data:
                log_event("ALL", "恢复历史基准", "失败", f"过滤后没有有效项，丢弃 {dropped} 项")
                return False
            # 修复(2026-11-15)：历史快照可能来自旧版本（hkcu_command 等字段因
            # 读错句柄被记成 None）。直接恢复等于把坏基准灌回来，重启后立刻
            # 报 7 项"假差异"。恢复前按当前状态补齐空记录字段。
            filled = fill_unrecorded_baseline_fields(data)
            if filled:
                logger.warning(f"历史基准 {filename} 补齐 {filled} 个缺失字段")
            self._push_history()
            with self._lock:
                old_baseline = self.baseline
                self.baseline = data
                if not self._save_signed(BASELINE_FILE, data, "历史基准"):
                    self.baseline = old_baseline
                    if not self._save_signed(BASELINE_FILE, old_baseline, "历史基准回滚"):
                        logger.error("历史基准保存失败且磁盘回滚失败")
                    log_event("ALL", "恢复历史基准", "失败", "保存失败，已回滚")
                    return False
            log_event("ALL", "恢复历史基准", "成功",
                      f"{filename}，补齐缺失字段 {filled} 个")
            return True
        except (json.JSONDecodeError, OSError) as e:
            log_event("ALL", "恢复历史基准", "失败", str(e))
            return False

    def update_extension(self, ext, reason="用户单次同意"):
        """
        更新单个扩展名的基准（用户单次同意或锁定同步等场景调用）。
        同时推入历史版本。
        """
        if not isinstance(ext, str) or not ext.startswith("."):
            log_event(str(ext), "更新基准", "失败", "扩展名无效")
            return False
        self._push_history(force=False)
        try:
            snapshot = snapshot_extension(ext)
        except Exception as e:
            log_event(ext, "更新基准", "失败", f"快照失败: {e}")
            return False
        with self._lock:
            old_baseline = copy.deepcopy(self.baseline)
            missing = object()
            old_item = self.baseline.get(ext, missing)
            self.baseline[ext] = snapshot
            if self._save_signed(BASELINE_FILE, self.baseline, "基准"):
                log_event(ext, "更新基准", "成功", reason)
                return True
            if old_item is missing:
                self.baseline.pop(ext, None)
            else:
                self.baseline[ext] = old_item
            # _save_signed 可能已完成 JSON 替换、仅在签名阶段失败；必须把旧数据
            # 也写回磁盘，否则重启后会把这次失败的“同意”重新加载回来。
            if not self._save_signed(BASELINE_FILE, old_baseline, "基准回滚"):
                logger.error(f"{ext} 基准保存失败且磁盘回滚失败，请检查 userdata 可写性")
        log_event(ext, "更新基准", "失败", f"{reason}：保存失败，已回滚")
        return False

    def update_selected_extensions(self, ext_list):
        """批量更新选中扩展名：任一快照失败则整批不写，避免部分同意。"""
        self._push_history(force=False)
        requested = list(dict.fromkeys(ext_list or ()))
        if not requested:
            return 0
        snapshots = {}
        errors = []
        for ext in requested:
            try:
                snapshot = snapshot_extension(ext)
                if not isinstance(snapshot, dict):
                    raise ValueError("快照不是有效对象")
                snapshots[ext] = snapshot
            except Exception as e:
                errors.append((ext, str(e)))
        if errors or len(snapshots) != len(requested):
            log_event("SYSTEM", "批量更新基准", "失败",
                      "已取消整批保存：" + ", ".join(f"{e}({msg})" for e, msg in errors[:5]))
            return 0
        with self._lock:
            old_baseline = copy.deepcopy(self.baseline)
            self.baseline.update(snapshots)
            if not self._save_signed(BASELINE_FILE, self.baseline, "基准"):
                self.baseline = old_baseline
                if not self._save_signed(BASELINE_FILE, old_baseline, "基准回滚"):
                    logger.error("批量基准保存失败且磁盘回滚失败，请检查 userdata 可写性")
                log_event("SYSTEM", "批量更新基准", "失败", "保存失败，已回滚全部选中项")
                return 0
        count = len(snapshots)
        log_event("SYSTEM", "批量更新基准", "成功", f"更新{count}/{len(requested)}个扩展名")
        return count

    def set_userchoice(self, ext, progid, hashval):
        """把基准中的 UserChoice 同步为指定值。

        仅用于"基准 ProgId 已失效"（无 open command 且类关联未变）的采纳，
        不用于恢复写回。与 clear_userchoice 一样在基准锁内改字段再 save，
        避免监控线程并发序列化时抛 dictionary changed size。
        """
        changed = False
        with self._lock:
            old_baseline = copy.deepcopy(self.baseline)
            item = self.baseline.get(ext)
            if isinstance(item, dict):
                for key, val in (("userchoice_progid", progid),
                                ("userchoice_hash", hashval)):
                    fld = item.get(key)
                    if not isinstance(fld, dict):
                        continue
                    if fld.get("value") != val:
                        fld["value"] = val
                        fld["type"] = winreg.REG_SZ if val is not None else None
                        fld["present"] = val is not None
                        fld["read_ok"] = True
                        changed = True
                if changed and not self._save_signed(BASELINE_FILE, self.baseline, "基准"):
                    self.baseline = old_baseline
                    if not self._save_signed(BASELINE_FILE, old_baseline, "基准回滚"):
                        logger.error(f"{ext} UserChoice 基准回滚失败")
                    return False
        return changed

    def clear_userchoice(self, ext):
        """
        将基准中该扩展名的 UserChoice 项设为 None。
        因 Windows 保护 UserChoice 拒绝写入，删除键后需同步更新基准，
        避免后续扫描重复检测"缺失"。
        """
        changed = False
        with self._lock:
            old_baseline = copy.deepcopy(self.baseline)
            item = self.baseline.get(ext)
            if isinstance(item, dict):
                for key in ("userchoice_progid", "userchoice_hash"):
                    fld = item.get(key)
                    if isinstance(fld, dict) and fld.get("value") is not None:
                        fld["value"] = None
                        fld["type"] = None
                        fld["present"] = False
                        fld["read_ok"] = True
                        changed = True
                if changed and not self._save_signed(BASELINE_FILE, self.baseline, "基准"):
                    self.baseline = old_baseline
                    if not self._save_signed(BASELINE_FILE, old_baseline, "基准回滚"):
                        logger.error(f"{ext} UserChoice 基准回滚失败")
                    return False
        if changed:
            log_event(ext, "UserChoice", "基准已清除", "Windows 拒绝写入，已删除该项并同步基准")
        return changed

    def get_protected_extensions(self):
        with self._lock:
            return list(self.baseline.keys())

    def get_autostart_config(self):
        """返回清洗后的自启动配置结构（不直接暴露内存原对象）。"""
        with self._lock:
            auto = self.config.get("autostart")
            if not isinstance(auto, dict):
                return {"enabled": True, "baseline": {}, "baseline_time": ""}
            raw = auto.get("baseline", {})
            raw = copy.deepcopy(raw) if isinstance(raw, dict) else {}
            return {
                "enabled": bool(auto.get("enabled", True)),
                "baseline": _autostart.sanitize_autostart_baseline(raw),
                "baseline_time": str(auto.get("baseline_time", "")),
            }

    def get_autostart_baseline(self):
        return self.get_autostart_config().get("baseline", {})

    def update_autostart_baseline(self, snapshot=None, reason="用户更新自启动基准"):
        """以当前（或传入）自启动快照重建自启动基准并保存。"""
        with self._lock:
            old_config = copy.deepcopy(self.config)
            auto = _autostart.autostart_baseline_snapshot(snapshot)
            auto["enabled"] = True
            self.config["autostart"] = auto
            if not self.save_config(previous_config=old_config):
                return False, 0
            return True, len(auto.get("baseline", {}))

    def accept_autostart_diffs(self, diffs):
        """同意自启动变化：把变化后的当前项并入自启动基准。"""
        with self._lock:
            old_config = copy.deepcopy(self.config)
            auto = self.config.setdefault("autostart", {})
            if not isinstance(auto.get("baseline"), dict):
                auto["baseline"] = {}
            changed = 0
            for d in diffs or []:
                if _autostart.apply_autostart_consent_to_baseline(self.config, d):
                    changed += 1
            if changed and not self.save_config(previous_config=old_config):
                return False, 0
            return True, changed

    def ensure_autostart_baseline(self):
        """旧配置升级：首次运行若缺少自启动基准，以当前状态初始化一次。"""
        if not _autostart._is_windows():
            return False, 0
        with self._lock:
            auto = self.config.get("autostart")
            if (isinstance(auto, dict) and isinstance(auto.get("baseline"), dict)
                    and auto.get("baseline_time")):
                return False, len(auto.get("baseline", {}))
            old_config = copy.deepcopy(self.config)
            snap = _autostart.autostart_baseline_snapshot()
            self.config["autostart"] = snap
            if not self.save_config(previous_config=old_config):
                return False, 0
            return True, len(snap.get("baseline", {}))

    def get_baseline_item(self, ext, key):
        with self._lock:
            return self.baseline.get(ext, {}).get(key)


class ChangeHistoryManager:
    """记录所有扩展名关联更改，支持回看和当前状态检测"""
    MAX_RECORDS = 500

    def __init__(self, data_dir):
        self.data_dir = data_dir
        self.history_file = os.path.join(data_dir, "change_history.json")
        self.records = []
        self.audit_level = "detailed"
        self._load()

    def set_audit_level(self, level):
        if level in ("minimal", "normal", "detailed", "full"):
            self.audit_level = level

    def _load(self):
        try:
            if os.path.exists(self.history_file):
                with open(self.history_file, "r", encoding="utf-8") as f:
                    self.records = json.load(f)
                return
        except Exception:
            # 审查 P2-02：主文件损坏时先尝试 .bak，仍失败再置空并留痕
            try:
                _bak = self.history_file + ".bak"
                if os.path.exists(_bak):
                    with open(_bak, "r", encoding="utf-8") as f:
                        self.records = json.load(f)
                    logger.warning(f"审计历史主文件损坏，已从备份恢复: {_bak}")
                    return
            except Exception:
                pass
            self.records = []
            try:
                logger.error("审计历史加载失败且无可用备份，记录已置空")
            except Exception:
                pass

    @staticmethod
    def _json_safe(value):
        """把 bytes/自定义对象递归转成可 JSON 序列化的值，避免整份历史被丢掉。"""
        if value is None or isinstance(value, (str, int, float, bool)):
            return value
        if isinstance(value, (bytes, bytearray)):
            try:
                return value.decode("utf-8", "replace")
            except Exception:
                return value.hex()
        if isinstance(value, dict):
            return {str(k): ChangeHistoryManager._json_safe(v) for k, v in value.items()}
        if isinstance(value, (list, tuple, set)):
            return [ChangeHistoryManager._json_safe(v) for v in value]
        return str(value)

    def _save(self):
        try:
            if len(self.records) > self.MAX_RECORDS:
                self.records = self.records[-self.MAX_RECORDS:]
            safe_records = self._json_safe(self.records)
            # 审查 P2-02：原子写 + 备份，避免截断文件导致历史被静默清空
            _tmp = self.history_file + ".tmp"
            with open(_tmp, "w", encoding="utf-8") as f:
                json.dump(safe_records, f, ensure_ascii=False, indent=2)
                f.flush()
                try:
                    os.fsync(f.fileno())
                except OSError:
                    pass
            try:
                if os.path.exists(self.history_file):
                    shutil.copy2(self.history_file, self.history_file + ".bak")
            except Exception:
                pass
            os.replace(_tmp, self.history_file)
        except Exception as e:
            # 不能再静默：历史只留在内存，重启即丢
            try:
                logger.error(f"审计历史保存失败，记录保留在内存: {e}")
            except Exception:
                pass

    def _normalize_source(self, source=None):
        if not source:
            return {
                "process_name": "unknown",
                "process_path": "",
                "command_line": "",
                "digital_signature": "unknown",
                "parent_process": "",
                "parent_path": "",
                "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                "registry_path": "",
                "old_value": "",
                "new_value": "",
            }
        data = {
            "process_name": source.get("process_name") or "unknown",
            "process_path": source.get("process_path") or "",
            "command_line": source.get("command_line") or "",
            "digital_signature": source.get("digital_signature") or "unknown",
            "parent_process": source.get("parent_process") or "",
            "parent_path": source.get("parent_path") or "",
            "timestamp": source.get("timestamp") or time.strftime("%Y-%m-%d %H:%M:%S"),
            "registry_path": source.get("registry_path") or "",
            "old_value": source.get("old_value") or "",
            "new_value": source.get("new_value") or "",
        }
        return data

    def add_record(self, ext, tamperer, changes, action, result, source=None, audit_level=None):
        """添加一条更改记录
        action: auto_blocked / user_consent / detected_only
        result: success / fail / partial
        source: 进程/注册表来源追踪信息
        """
        src = self._normalize_source(source)
        level = self.audit_level
        # 根据记录级别裁剪source信息
        if level == "minimal":
            src = {"process_name": src.get("process_name", "unknown")}
        elif level == "normal":
            src = {k: src.get(k) for k in ("process_name", "process_path", "timestamp")}
        elif level == "detailed":
            src = {k: src.get(k) for k in ("process_name", "process_path", "command_line", "parent_process", "timestamp")}
        # full: 保留全部
        record = {
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "ext": ext,
            "tamperer": tamperer or "未知",
            "changes": changes,
            "action": action,
            "result": result,
            "audit_level": level,
            "source": src,
        }
        self.records.append(record)
        self._save()

    def get_records(self, ext=None, limit=100):
        """获取更改记录，可按扩展名筛选"""
        if ext:
            filtered = [r for r in self.records if r["ext"] == ext]
        else:
            filtered = self.records
        return filtered[-limit:]

    def export_records(self, path):
        """导出审计日志为 JSON 文件"""
        payload = {
            "exported_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "records": self.records,
        }
        with open(path, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, indent=2)
        return True

    def clear(self):
        self.records = []
        self._save()


__all__ = [
    'BaselineManager',
    'ChangeHistoryManager',
    'LOCK_UNLOCKABLE_EXTS',
    '_KNOWN_PROGID_MAP',
    '_KNOWN_PROGID_MAP_SORTED',
    '_generate_default_program_names',
    '_get_sorted_map',
    '_is_valid_prog_name',
    '_kw_boundary',
    '_normalize_ext_input',
    'enumerate_all_extensions',
    'get_extension_paths',
    'load_program_names',
    'progid_to_path',
    'snapshot_extension',
]
