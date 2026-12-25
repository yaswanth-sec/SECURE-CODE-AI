"""Secure extraction and handling for archives, source files, and folder uploads."""

import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import zipfile
from werkzeug.utils import secure_filename

from backend.config import Config

ARCHIVE_EXTS = (".zip", ".tar", ".tar.gz", ".tgz", ".7z", ".rar")

SUPPORTED_SOURCE_EXTS = {
    ".py", ".java", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx",
    ".c", ".h", ".cpp", ".hpp", ".cc", ".cs", ".go", ".php", ".rb",
    ".kt", ".kts", ".swift", ".html", ".htm", ".css", ".sql",
    ".sh", ".bash", ".ps1", ".json", ".yaml", ".yml", ".tf", ".hcl",
    ".xml", ".env", ".ini", ".toml", ".cfg", ".conf",
}
SUPPORTED_FILENAMES = {"dockerfile", "makefile", "jenkinsfile", ".env"}


def _is_safe_rel_path(raw_name):
    if not raw_name:
        return False
    norm = raw_name.replace("\\", "/")
    if norm.startswith("/") or (len(norm) >= 2 and norm[1] == ":"):
        return False
    parts = [p for p in norm.split("/") if p not in ("", ".")]
    if not parts or any(p == ".." for p in parts):
        return False
    return True


def _validate_extracted_tree(root):
    root = root.resolve()
    total_files = 0
    total_bytes = 0
    for item in root.rglob("*"):
        if item.is_symlink():
            raise ValueError("Symbolic links inside archives are not permitted.")
        if item.is_file():
            total_files += 1
            if total_files > Config.MAX_EXTRACTED_FILES:
                raise ValueError(f"Archive exceeds maximum file limit ({Config.MAX_EXTRACTED_FILES}).")
            total_bytes += item.stat().st_size
            if total_bytes > Config.MAX_EXTRACTED_BYTES:
                raise ValueError("Extracted archive exceeds maximum allowed size.")
            resolved = item.resolve()
            if not str(resolved).startswith(str(root) + os.sep):
                raise ValueError("Unsafe extracted path detected.")


def safe_extract_zip(archive_path, destination):
    dest = Path(destination).resolve()
    dest.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(archive_path) as zf:
        infos = zf.infolist()
        if len(infos) > Config.MAX_EXTRACTED_FILES:
            raise ValueError(f"ZIP contains too many entries (max {Config.MAX_EXTRACTED_FILES}).")
        total_uncompressed = 0
        for member in infos:
            name = member.filename
            if not name or name.endswith("/"):
                continue
            if not _is_safe_rel_path(name):
                raise ValueError(f"Unsafe ZIP path detected: {name}")
            # Detect symlinks (Unix external_attr mode 0120000)
            if (member.external_attr >> 16) & 0o170000 == 0o120000:
                raise ValueError("Symlinks in ZIP archives are blocked.")
            total_uncompressed += member.file_size
            if total_uncompressed > Config.MAX_EXTRACTED_BYTES:
                raise ValueError("ZIP uncompressed size exceeds safety limit.")
            target = (dest / name).resolve()
            if not str(target).startswith(str(dest) + os.sep):
                raise ValueError("Unsafe ZIP path traversal detected.")
        zf.extractall(dest)
    _validate_extracted_tree(dest)


def safe_extract_tar(archive_path, destination):
    dest = Path(destination).resolve()
    dest.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive_path, "r:*") as tf:
        members = tf.getmembers()
        if len(members) > Config.MAX_EXTRACTED_FILES:
            raise ValueError(f"TAR contains too many entries (max {Config.MAX_EXTRACTED_FILES}).")
        total_size = 0
        safe_members = []
        for m in members:
            if m.issym() or m.islnk():
                raise ValueError("Symbolic/hard links in TAR archives are blocked.")
            if m.isdir():
                if not _is_safe_rel_path(m.name) and m.name not in (".", "./"):
                    raise ValueError(f"Unsafe TAR directory path: {m.name}")
                continue
            if not m.isreg():
                continue
            if not _is_safe_rel_path(m.name):
                raise ValueError(f"Unsafe TAR path detected: {m.name}")
            total_size += m.size
            if total_size > Config.MAX_EXTRACTED_BYTES:
                raise ValueError("TAR uncompressed size exceeds safety limit.")
            target = (dest / m.name).resolve()
            if not str(target).startswith(str(dest) + os.sep):
                raise ValueError("Unsafe TAR path traversal detected.")
            safe_members.append(m)
        for m in safe_members:
            tf.extract(m, dest)
    _validate_extracted_tree(dest)


def _find_archive_tool(candidates):
    for name in candidates:
        exe = shutil.which(name)
        if exe:
            return exe
    common_win = [
        r"C:\Program Files\7-Zip\7z.exe",
        r"C:\Program Files (x86)\7-Zip\7z.exe",
        r"C:\Program Files\WinRAR\UnRAR.exe",
    ]
    for p in common_win:
        if Path(p).exists():
            for c in candidates:
                if c.lower() in Path(p).name.lower():
                    return p
    return None


def safe_extract_external(archive_path, destination, ext):
    dest = Path(destination).resolve()
    dest.mkdir(parents=True, exist_ok=True)
    if ext == ".7z":
        exe = _find_archive_tool(["7z", "7za", "7zr"])
        if not exe:
            raise RuntimeError(
                "7-Zip ('7z' / '7za') is required to extract .7z archives. "
                "Install 7-Zip (Windows: winget install 7zip.7zip | macOS: brew install p7zip | Linux: sudo apt install p7zip-full)."
            )
        proc = subprocess.run([exe, "x", "-y", f"-o{dest}", str(archive_path)], capture_output=True, text=True, timeout=60)
    elif ext == ".rar":
        exe = _find_archive_tool(["unrar", "rar", "7z"])
        if not exe:
            raise RuntimeError(
                "WinRAR/UnRAR ('unrar' or '7z') is required to extract .rar archives. "
                "Install WinRAR/unrar or upload a .zip/.tar/.tar.gz archive instead."
            )
        if "unrar" in Path(exe).name.lower() or "rar" == Path(exe).stem.lower():
            proc = subprocess.run([exe, "x", "-o+", "-y", str(archive_path), str(dest)], capture_output=True, text=True, timeout=60)
        else:
            proc = subprocess.run([exe, "x", "-y", f"-o{dest}", str(archive_path)], capture_output=True, text=True, timeout=60)
    else:
        raise ValueError(f"Unsupported archive format: {ext}")

    if proc.returncode != 0:
        raise ValueError("Archive extraction failed; file may be corrupted or encrypted.")
    _validate_extracted_tree(dest)


def save_uploaded_sources(files, workspace_dir):
    """Handle single archive, single/multiple source files, or folder uploads safely."""
    ws = Path(workspace_dir).resolve()
    ws.mkdir(parents=True, exist_ok=True)

    valid_files = [f for f in files if f and f.filename]
    if not valid_files:
        raise ValueError("No files were provided.")

    if len(valid_files) == 1:
        fname = valid_files[0].filename
        lower = fname.lower()
        for ext in ARCHIVE_EXTS:
            if lower.endswith(ext):
                archive_file = ws.parent / f"upload{ext}"
                valid_files[0].save(archive_file)
                if archive_file.stat().st_size > Config.MAX_ARCHIVE_BYTES:
                    raise ValueError("Uploaded archive exceeds 50 MB maximum size.")
                if ext == ".zip":
                    safe_extract_zip(archive_file, ws)
                elif ext in (".tar", ".tar.gz", ".tgz"):
                    safe_extract_tar(archive_file, ws)
                else:
                    safe_extract_external(archive_file, ws, ext)
                return Path(fname).name, f"archive ({ext})"

    # Individual / multiple source files / folder upload
    if len(valid_files) > Config.MAX_EXTRACTED_FILES:
        raise ValueError(f"Too many files uploaded (max {Config.MAX_EXTRACTED_FILES}).")

    total_bytes = 0
    saved_count = 0
    for f in valid_files:
        raw_rel = f.filename.replace("\\", "/")
        if not _is_safe_rel_path(raw_rel):
            # Fallback to sanitized basename if browser sends an unsafe path
            rel_path = Path(secure_filename(Path(raw_rel).name) or "source.txt")
        else:
            parts = [secure_filename(p) for p in raw_rel.split("/") if p not in ("", ".", "..")]
            parts = [p for p in parts if p]
            rel_path = Path(*parts) if parts else Path("source.txt")

        suffix = rel_path.suffix.lower()
        bname = rel_path.name.lower()
        if suffix not in SUPPORTED_SOURCE_EXTS and bname not in SUPPORTED_FILENAMES:
            # Skip unsupported binary files in folder uploads, fail if single unsupported file
            if len(valid_files) == 1:
                raise ValueError(f"Unsupported file type '{rel_path.name}'. Upload source code or a supported archive.")
            continue

        dest_file = (ws / rel_path).resolve()
        if not str(dest_file).startswith(str(ws) + os.sep):
            raise ValueError("Unsafe upload path detected.")
        dest_file.parent.mkdir(parents=True, exist_ok=True)
        f.save(dest_file)
        total_bytes += dest_file.stat().st_size
        if total_bytes > Config.MAX_EXTRACTED_BYTES:
            raise ValueError("Uploaded files exceed maximum size limit.")
        saved_count += 1

    if saved_count == 0:
        raise ValueError("No supported source code files were found in the upload.")

    label = valid_files[0].filename if len(valid_files) == 1 else f"{saved_count} source files"
    input_type = "single_file" if len(valid_files) == 1 else "multi_file_or_folder"
    return label, input_type
