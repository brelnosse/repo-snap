"""Moteur d'empaquetage en streaming avec vérification SHA-256 et sécurité Path Traversal."""

from __future__ import annotations

import base64
import fnmatch
import hashlib
import os
import sys
import tarfile
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Iterator

# Motifs ignorés par défaut pour éviter d'inclure des dossiers techniques lourds ou privés
DEFAULT_EXCLUDES: tuple[str, ...] = (
    ".git",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".DS_Store",
    "Thumbs.db",
)

# 57 octets bruts = 76 caractères Base64 exacts (multiple de 3 en entrée et de 4 en sortie),
# ce qui permet de décoder chaque ligne indépendamment sans problème de padding intermédiaire.
_B64_LINE_RAW_BYTES = 57
_B64_CHUNK_BYTES = _B64_LINE_RAW_BYTES * 1024
_HASH_CHUNK_BYTES = 65536


@dataclass(frozen=True)
class CollectedItem:
    """Représente un fichier ou un dossier vide sélectionné pour l'archivage."""

    abs_path: Path
    rel_posix: str
    is_dir: bool


@dataclass(frozen=True)
class PackResult:
    """Résumé détaillé retourné après la génération d'un script auto-extractible."""

    output_path: Path
    files_count: int
    empty_dirs_count: int
    archive_size_bytes: int
    sha256: str


def load_gitignore_patterns(source_dir: Path) -> list[str]:
    """Charge les motifs d'exclusion simples depuis le fichier .gitignore racine."""
    gitignore_path = source_dir / ".gitignore"
    if not gitignore_path.is_file():
        return []

    patterns: list[str] = []
    for raw_line in gitignore_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw_line.strip()
        # Ignore les commentaires, les lignes vides et les règles de négation (!)
        if not line or line.startswith("#") or line.startswith("!"):
            continue
        patterns.append(line)
    return patterns


def _match_pattern(rel_posix: str, is_dir: bool, pattern: str) -> bool:
    """Vérifie si un chemin relatif POSIX correspond à un motif glob ou dossier."""
    pattern = pattern.strip()
    if not pattern or pattern.startswith("#"):
        return False

    dir_only = pattern.endswith("/")
    if dir_only:
        pattern = pattern.rstrip("/")
        if not is_dir:
            parts = rel_posix.split("/")
            return any(fnmatch.fnmatch(part, pattern) for part in parts[:-1])

    if "/" in pattern:
        clean = pattern.lstrip("/")
        return fnmatch.fnmatch(rel_posix, clean) or rel_posix.startswith(clean + "/")

    parts = rel_posix.split("/")
    return any(fnmatch.fnmatch(part, pattern) for part in parts)


def should_exclude(rel_posix: str, is_dir: bool, patterns: list[str]) -> bool:
    """Retourne True si l'élément doit être exclu selon la liste de motifs active."""
    return any(_match_pattern(rel_posix, is_dir, pat) for pat in patterns)


def collect_project_items(
    source_dir: Path,
    exclude_patterns: list[str],
    output_file: Path | None = None,
) -> list[CollectedItem]:
    """Parcourt le projet de manière déterministe et sécurisée (liens symboliques ignorés)."""
    source_root = source_dir.resolve()
    if not source_root.is_dir():
        raise FileNotFoundError(f"Dossier source introuvable : {source_dir}")

    output_resolved = output_file.resolve() if output_file is not None else None
    items: list[CollectedItem] = []

    for root_str, dirnames, filenames in os.walk(source_root, followlinks=False):
        root_path = Path(root_str)

        kept_dirs: list[str] = []
        for dname in sorted(dirnames):
            full_dir = root_path / dname
            if full_dir.is_symlink():
                print(f"[avertissement] Lien symbolique ignoré : {full_dir}", file=sys.stderr)
                continue

            resolved_dir = full_dir.resolve()
            if not resolved_dir.is_relative_to(source_root):
                continue

            rel_posix = full_dir.relative_to(source_root).as_posix()
            if should_exclude(rel_posix, is_dir=True, patterns=exclude_patterns):
                continue

            kept_dirs.append(dname)

        # Modifie dirnames sur place pour éviter de descendre dans les dossiers exclus
        dirnames[:] = kept_dirs

        included_files_in_dir = 0
        for fname in sorted(filenames):
            full_file = root_path / fname
            if full_file.is_symlink():
                print(f"[avertissement] Lien symbolique ignoré : {full_file}", file=sys.stderr)
                continue

            resolved_file = full_file.resolve()
            # Empêche l'auto-inclusion si le script de sortie se trouve dans le dossier source
            if output_resolved is not None and resolved_file == output_resolved:
                continue
            if not resolved_file.is_relative_to(source_root):
                continue

            rel_posix = full_file.relative_to(source_root).as_posix()
            if should_exclude(rel_posix, is_dir=False, patterns=exclude_patterns):
                continue

            items.append(CollectedItem(abs_path=full_file, rel_posix=rel_posix, is_dir=False))
            included_files_in_dir += 1

        # Préserve les dossiers vides (hors répertoire racine)
        if root_path != source_root and not kept_dirs and included_files_in_dir == 0:
            rel_posix = root_path.relative_to(source_root).as_posix()
            items.append(CollectedItem(abs_path=root_path, rel_posix=rel_posix, is_dir=True))

    return items


def _write_tar_gz(items: list[CollectedItem], target_file: BinaryIO) -> None:
    """écrit tous les éléments collectés dans une archive .tar.gz."""
    with tarfile.open(fileobj=target_file, mode="w:gz") as tar:
        for item in items:
            tar.add(item.abs_path, arcname=item.rel_posix, recursive=False)


def _write_zip(items: list[CollectedItem], target_file: BinaryIO) -> None:
    """écrit tous les éléments collectés dans une archive .zip compressée."""
    with zipfile.ZipFile(target_file, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for item in items:
            if item.is_dir:
                zinfo = zipfile.ZipInfo(item.rel_posix.rstrip("/") + "/")
                zf.writestr(zinfo, b"")
            else:
                zf.write(item.abs_path, arcname=item.rel_posix)


def _compute_sha256_and_size(file_obj: BinaryIO) -> tuple[str, int]:
    """Calcule l'empreinte SHA-256 et la taille totale en streaming."""
    file_obj.seek(0)
    hasher = hashlib.sha256()
    total_size = 0
    while True:
        chunk = file_obj.read(_HASH_CHUNK_BYTES)
        if not chunk:
            break
        hasher.update(chunk)
        total_size += len(chunk)
    return hasher.hexdigest(), total_size


def _iter_base64_lines(file_obj: BinaryIO) -> Iterator[str]:
    """Streame le contenu binaire en lignes Base64 de 76 caractères."""
    file_obj.seek(0)
    while True:
        chunk = file_obj.read(_B64_CHUNK_BYTES)
        if not chunk:
            break
        encoded = base64.b64encode(chunk).decode("ascii")
        for i in range(0, len(encoded), 76):
            yield encoded[i : i + 76]


def _write_sh_script(
    output_path: Path,
    project_name: str,
    sha256: str,
    archive_file: BinaryIO,
) -> None:
    """Génère le script Bash (.sh) autonome avec vérification SHA-256 et anti Tar-Slip."""
    safe_dest = project_name.replace("'", "'\"'\"'")
    with output_path.open("w", encoding="utf-8", newline="\n") as out:
        out.write("#!/usr/bin/env bash\n")
        out.write("set -euo pipefail\n\n")
        out.write(f"DEFAULT_DEST='{safe_dest}'\n")
        out.write('DEST="${1:-$DEFAULT_DEST}"\n')
        out.write(f"EXPECTED_SHA256='{sha256}'\n\n")
        out.write('TMP_ARCHIVE="$(mktemp)"\n')
        out.write('cleanup() { rm -f "$TMP_ARCHIVE"; }\n')
        out.write("trap cleanup EXIT\n\n")
        # Compatibilité GNU coreutils (base64 -d) et macOS/BSD (base64 -D)
        out.write("decode_base64() {\n")
        out.write("  if printf '' | base64 -d >/dev/null 2>&1; then\n")
        out.write("    base64 -d\n")
        out.write("  else\n")
        out.write("    base64 -D\n")
        out.write("  fi\n")
        out.write("}\n\n")
        out.write('decode_base64 << \'EOF_REPO_SNAP_ARCHIVE\' > "$TMP_ARCHIVE"\n')
        for line in _iter_base64_lines(archive_file):
            out.write(line + "\n")
        out.write("EOF_REPO_SNAP_ARCHIVE\n\n")
        # Contrôle d'intégrité SHA-256
        out.write("if command -v sha256sum >/dev/null 2>&1; then\n")
        out.write("  ACTUAL_SHA256=\"$(sha256sum \"$TMP_ARCHIVE\" | awk '{print $1}')\"\n")
        out.write("elif command -v shasum >/dev/null 2>&1; then\n")
        out.write("  ACTUAL_SHA256=\"$(shasum -a 256 \"$TMP_ARCHIVE\" | awk '{print $1}')\"\n")
        out.write("else\n")
        out.write("  echo 'Erreur: sha256sum ou shasum introuvable.' >&2\n")
        out.write("  exit 1\n")
        out.write("fi\n\n")
        out.write('if [ "$ACTUAL_SHA256" != "$EXPECTED_SHA256" ]; then\n')
        out.write("  echo \"Erreur: empreinte SHA-256 invalide (attendu: $EXPECTED_SHA256, obtenu: $ACTUAL_SHA256).\" >&2\n")
        out.write("  exit 1\n")
        out.write("fi\n\n")
        # Validation des chemins contre le Path Traversal (Tar Slip)
        out.write("while IFS= read -r entry; do\n")
        out.write('  case "$entry" in\n')
        out.write("    /*|../*|*/../*|*/..|..)\n")
        out.write("      echo \"Erreur de securite: chemin interdit dans l'archive ($entry).\" >&2\n")
        out.write("      exit 1\n")
        out.write("      ;;\n")
        out.write("  esac\n")
        out.write('done < <(tar -tzf "$TMP_ARCHIVE")\n\n')
        out.write('mkdir -p "$DEST"\n')
        out.write('tar -xzf "$TMP_ARCHIVE" -C "$DEST"\n')
        out.write('echo "Projet extrait avec succes dans : $DEST"\n')

    try:
        os.chmod(output_path, 0o755)
    except OSError:
        pass


def _write_ps1_script(
    output_path: Path,
    project_name: str,
    sha256: str,
    archive_file: BinaryIO,
) -> None:
    """Génère le script PowerShell (.ps1) autonome avec décodage ligne par ligne, SHA-256 et anti Zip-Slip."""
    safe_dest = project_name.replace("'", "''")
    with output_path.open("w", encoding="utf-8", newline="\n") as out:
        out.write("param(\n")
        out.write(f"    [string]$Dest = '{safe_dest}'\n")
        out.write(")\n")
        out.write("$ErrorActionPreference = 'Stop'\n")
        out.write(f"$ExpectedSha256 = '{sha256}'\n\n")
        # Séparation volontaire des guillemets pour éviter tout conflit avec un here-string externe
        out.write("$b64 = @" + "'\n")
        for line in _iter_base64_lines(archive_file):
            out.write(line + "\n")
        out.write("'" + "@\n\n")
        out.write("$tmpZip = [System.IO.Path]::Combine(\n")
        out.write("    [System.IO.Path]::GetTempPath(),\n")
        out.write("    'repo-snap_' + [System.Guid]::NewGuid().ToString('N') + '.zip'\n")
        out.write(")\n\n")
        out.write("try {\n")
        out.write("    $reader = New-Object System.IO.StringReader($b64)\n")
        out.write("    $fs = [System.IO.File]::Create($tmpZip)\n")
        out.write("    try {\n")
        out.write("        while ($null -ne ($line = $reader.ReadLine())) {\n")
        out.write("            $trimmed = $line.Trim()\n")
        out.write("            if ($trimmed.Length -gt 0) {\n")
        out.write("                $bytes = [System.Convert]::FromBase64String($trimmed)\n")
        out.write("                $fs.Write($bytes, 0, $bytes.Length)\n")
        out.write("            }\n")
        out.write("        }\n")
        out.write("    } finally {\n")
        out.write("        $fs.Dispose()\n")
        out.write("        $reader.Dispose()\n")
        out.write("    }\n\n")
        out.write("    $actualHash = (Get-FileHash -Path $tmpZip -Algorithm SHA256).Hash.ToLowerInvariant()\n")
        out.write("    if ($actualHash -ne $ExpectedSha256.ToLowerInvariant()) {\n")
        out.write('        throw "Erreur: empreinte SHA-256 invalide (attendu: $ExpectedSha256, obtenu: $actualHash)."\n')
        out.write("    }\n\n")
        out.write("    Add-Type -AssemblyName System.IO.Compression.FileSystem\n")
        out.write("    $destFull = [System.IO.Path]::GetFullPath($Dest)\n")
        out.write("    [System.IO.Directory]::CreateDirectory($destFull) | Out-Null\n")
        out.write("    $destPrefix = $destFull.TrimEnd('\\', '/') + [System.IO.Path]::DirectorySeparatorChar\n")
        out.write("    $pathComparison = if ($PSVersionTable.PSEdition -eq 'Desktop' -or $IsWindows) {\n")
        out.write("        [System.StringComparison]::OrdinalIgnoreCase\n")
        out.write("    } else {\n")
        out.write("        [System.StringComparison]::Ordinal\n")
        out.write("    }\n\n")
        out.write("    $archive = [System.IO.Compression.ZipFile]::OpenRead($tmpZip)\n")
        out.write("    try {\n")
        out.write("        foreach ($entry in $archive.Entries) {\n")
        out.write("            $relPath = $entry.FullName -replace '/', [System.IO.Path]::DirectorySeparatorChar\n")
        out.write("            $targetPath = [System.IO.Path]::GetFullPath([System.IO.Path]::Combine($destFull, $relPath))\n")
        out.write("            if (-not $targetPath.StartsWith($destPrefix, $pathComparison) -and $targetPath -ne $destFull) {\n")
        out.write('                throw "Erreur de securite: chemin interdit dans l\'archive ($($entry.FullName))."\n')
        out.write("            }\n")
        out.write("            if ($entry.FullName.EndsWith('/') -or $entry.FullName.EndsWith('\\')) {\n")
        out.write("                [System.IO.Directory]::CreateDirectory($targetPath) | Out-Null\n")
        out.write("            } else {\n")
        out.write("                $parentDir = [System.IO.Path]::GetDirectoryName($targetPath)\n")
        out.write("                if ($parentDir) {\n")
        out.write("                    [System.IO.Directory]::CreateDirectory($parentDir) | Out-Null\n")
        out.write("                }\n")
        out.write("                [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $targetPath, $true)\n")
        out.write("            }\n")
        out.write("        }\n")
        out.write("    } finally {\n")
        out.write("        $archive.Dispose()\n")
        out.write("    }\n\n")
        out.write('    Write-Host "Projet extrait avec succes dans : $destFull"\n')
        out.write("} finally {\n")
        out.write("    if (Test-Path -LiteralPath $tmpZip) {\n")
        out.write("        Remove-Item -LiteralPath $tmpZip -Force\n")
        out.write("    }\n")
        out.write("}\n")


def pack_project(
    source_dir: str | Path,
    output_path: str | Path,
    *,
    excludes: list[str] | None = None,
    use_default_excludes: bool = True,
    use_gitignore: bool = False,
    force: bool = False,
) -> PackResult:
    """Empaquette le dossier source dans un script auto-extractible .sh ou .ps1."""
    src = Path(source_dir).resolve()
    out = Path(output_path)

    ext = out.suffix.lower()
    if ext not in {".sh", ".ps1"}:
        raise ValueError("Le fichier de sortie doit se terminer par .sh ou .ps1")

    if out.exists() and not force:
        raise FileExistsError(
            f"Le fichier '{out}' existe déjà. Utilisez --force pour l'écarter."
        )

    patterns: list[str] = []
    if use_default_excludes:
        patterns.extend(DEFAULT_EXCLUDES)
    if use_gitignore:
        patterns.extend(load_gitignore_patterns(src))
    if excludes:
        patterns.extend(excludes)

    items = collect_project_items(src, exclude_patterns=patterns, output_file=out)
    files_count = sum(1 for item in items if not item.is_dir)
    empty_dirs_count = sum(1 for item in items if item.is_dir)

    out.parent.mkdir(parents=True, exist_ok=True)

    # Archive stockée sur disque temporaire pour limiter la consommation RAM
    with tempfile.TemporaryFile() as tmp_archive:
        if ext == ".sh":
            _write_tar_gz(items, tmp_archive)
        else:
            _write_zip(items, tmp_archive)

        tmp_archive.flush()
        sha256, archive_size = _compute_sha256_and_size(tmp_archive)

        if ext == ".sh":
            _write_sh_script(out, src.name, sha256, tmp_archive)
        else:
            _write_ps1_script(out, src.name, sha256, tmp_archive)

    return PackResult(
        output_path=out,
        files_count=files_count,
        empty_dirs_count=empty_dirs_count,
        archive_size_bytes=archive_size,
        sha256=sha256,
    )
