"""Prepare version resources and pinned Windows binaries for the installer."""
import hashlib
from pathlib import Path
import urllib.request
from zipfile import ZipFile

from umbra import __version__


def unpack(name, url, sha, folder, files):
    archive = Path("build", name)
    if not archive.exists():
        urllib.request.urlretrieve(url, archive)
    if hashlib.sha256(archive.read_bytes()).hexdigest() != sha:
        raise ValueError(f"SHA256 mismatch: {archive}")
    target = Path("dist", folder)
    target.mkdir(exist_ok=True, parents=True)
    with ZipFile(archive) as z:
        for member in files:
            (target / Path(member).name).write_bytes(z.read(member))


Path("build").mkdir(exist_ok=True)
version = tuple(map(int, __version__.split("."))) + (0,)
Path("build/version.txt").write_text(f"""
VSVersionInfo(ffi=FixedFileInfo(filevers={version}, prodvers={version}, mask=63,
flags=0, OS=262148, fileType=1, subtype=0, date=(0, 0)), kids=[
StringFileInfo([StringTable('040904B0', [
StringStruct('ProductName', 'Umbra'), StringStruct('FileDescription', 'Umbra'),
StringStruct('ProductVersion', '{__version__}'), StringStruct('FileVersion', '{__version__}')])]),
VarFileInfo([VarStruct('Translation', [1033, 1200])])])
""", encoding="utf-8")

unpack("xray.zip", "https://github.com/XTLS/Xray-core/releases/download/v26.3.27/Xray-windows-64.zip",
       "d004c39288ce9ada487c6f398c7c545f7d749e44bdfdd59dbc9f865afba4e1ad",
       "core", ["xray.exe", "geoip.dat", "geosite.dat", "LICENSE"])

release = "sing-box-1.14.9-windows-amd64"
unpack("build-sing.zip", f"https://github.com/SagerNet/sing-box/releases/download/v1.14.9/{release}.zip",
       "51fe912f6b357aca1863a747e9e521603c922fdc1557eecbef5f1271186c76f1",
       "tun", [f"{release}/{file}" for file in ("sing-box.exe", "LICENSE")])
