"""Tests unitaires et d'intégration pour repo-snap."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from repo_snap.cli import main
from repo_snap.packer import pack_project


def _create_sample_project(base: Path) -> Path:
    """Crée un mini-projet réaliste contenant texte, binaire, fichiers/dossiers vides et exclusions."""
    proj = base / "demo_project"
    proj.mkdir()

    # Fichier texte UTF-8 avec accents et emoji
    (proj / "README.txt").write_text("Bonjour éàü 🚀\nLigne 2\n", encoding="utf-8")
    # Fichier binaire couvrant l'ensemble des octets 0..255
    (proj / "data.bin").write_bytes(bytes(range(256)) * 64)
    # Fichier vide (0 octet)
    (proj / "empty.txt").write_bytes(b"")
    # Fichier caché
    (proj / ".env.example").write_text("API_KEY=demo\n", encoding="utf-8")
    # Sous-dossier contenant espaces et parenthèses
    sub = proj / "sous dossier"
    sub.mkdir()
    (sub / "test (1).txt").write_text("ok", encoding="utf-8")
    # Dossier vide devant être préservé
    (proj / "dossier_vide").mkdir()

    # Éléments devant être ignorés par défaut ou via .gitignore
    (proj / ".git").mkdir()
    (proj / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (proj / "debug.log").write_text("ignore me", encoding="utf-8")
    (proj / ".gitignore").write_text("*.log\nbuild/\n", encoding="utf-8")
    (proj / "build").mkdir()
    (proj / "build" / "out.bin").write_bytes(b"\x00\x01")

    return proj


def _assert_extracted_matches(extracted: Path) -> None:
    """Vérifie bit à bit l'intégrité du projet extrait et le respect des exclusions."""
    assert (extracted / "README.txt").read_text(encoding="utf-8") == "Bonjour éàü 🚀\nLigne 2\n"
    assert (extracted / "data.bin").read_bytes() == bytes(range(256)) * 64
    assert (extracted / "empty.txt").read_bytes() == b""
    assert (extracted / ".env.example").read_text(encoding="utf-8") == "API_KEY=demo\n"
    assert (extracted / "sous dossier" / "test (1).txt").read_text(encoding="utf-8") == "ok"
    assert (extracted / "dossier_vide").is_dir()
    assert not (extracted / ".git").exists()
    assert not (extracted / "debug.log").exists()
    assert not (extracted / "build").exists()


def test_dry_run_and_self_exclusion(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Vérifie le mode dry-run, l'auto-exclusion du script cible et l'exclusion de .git/."""
    proj = _create_sample_project(tmp_path)
    out_inside = proj / "installer.ps1"
    out_inside.write_text("placeholder", encoding="utf-8")

    code = main([str(proj), str(out_inside), "--use-gitignore", "--dry-run"])
    assert code == 0

    # Vérification ligne par ligne pour éviter qu'une sous-chaîne comme ".git" ne matche ".gitignore"
    lines = capsys.readouterr().out.splitlines()
    assert "[FILE] data.bin" in lines
    assert "[FILE] .gitignore" in lines
    assert "[FILE] installer.ps1" not in lines
    assert "[FILE] debug.log" not in lines
    assert "[FILE] .git/HEAD" not in lines
    assert not any(line.endswith(" .git") or " .git/" in line for line in lines)


def test_refuses_overwrite_without_force(tmp_path: Path) -> None:
    """Vérifie qu'un fichier existant n'est pas écrasé sans l'option force."""
    proj = _create_sample_project(tmp_path)
    out_ps1 = tmp_path / "installer.ps1"
    out_ps1.write_text("existing", encoding="utf-8")

    with pytest.raises(FileExistsError):
        pack_project(proj, out_ps1, force=False)


def test_skips_symlinks(tmp_path: Path) -> None:
    """Vérifie que les liens symboliques pointant hors du projet sont ignorés."""
    proj = _create_sample_project(tmp_path)
    secret = tmp_path / "outside_secret.txt"
    secret.write_text("TOP_SECRET", encoding="utf-8")
    link = proj / "leak.txt"
    try:
        link.symlink_to(secret)
    except OSError:
        pytest.skip("Création de liens symboliques non autorisée sur cet environnement.")

    out_sh = tmp_path / "installer.sh"
    res = pack_project(proj, out_sh, use_gitignore=True)
    assert res.files_count == 6  # .gitignore inclus, leak.txt ignoré


def test_generate_and_extract_sh(tmp_path: Path) -> None:
    """Teste la génération et l'extraction réelle d'un script Bash (.sh)."""
    proj = _create_sample_project(tmp_path)
    out_sh = tmp_path / "installer.sh"

    res = pack_project(proj, out_sh, use_gitignore=True)
    assert out_sh.is_file()
    assert len(res.sha256) == 64

    bash = shutil.which("bash")
    if os.name == "nt" or not bash:
        pytest.skip("Exécution bash ignorée sur cet environnement.")

    extracted = tmp_path / "extracted_sh"
    subprocess.run([bash, str(out_sh), str(extracted)], check=True)
    _assert_extracted_matches(extracted)


def test_generate_and_extract_ps1(tmp_path: Path) -> None:
    """Teste la génération et l'extraction réelle d'un script PowerShell (.ps1)."""
    proj = _create_sample_project(tmp_path)
    out_ps1 = tmp_path / "installer.ps1"

    res = pack_project(proj, out_ps1, use_gitignore=True)
    assert out_ps1.is_file()
    assert len(res.sha256) == 64

    pwsh = shutil.which("pwsh") or shutil.which("powershell")
    if not pwsh:
        pytest.skip("PowerShell non disponible sur cet environnement.")

    extracted = tmp_path / "extracted_ps1"
    cmd = [pwsh, "-NoProfile"]
    if os.name == "nt":
        cmd += ["-ExecutionPolicy", "Bypass"]
    cmd += ["-File", str(out_ps1), "-Dest", str(extracted)]

    subprocess.run(cmd, check=True)
    _assert_extracted_matches(extracted)


def test_corrupted_sha256_fails(tmp_path: Path) -> None:
    """Vérifie qu'une altération de l'empreinte SHA-256 bloque bien l'extraction."""
    proj = _create_sample_project(tmp_path)

    pwsh = shutil.which("pwsh") or shutil.which("powershell")
    if pwsh:
        out_ps1 = tmp_path / "bad.ps1"
        res = pack_project(proj, out_ps1, use_gitignore=True)
        bad_hash = ("0" if res.sha256[0] != "0" else "1") + res.sha256[1:]
        content = out_ps1.read_text(encoding="utf-8").replace(res.sha256, bad_hash, 1)
        out_ps1.write_text(content, encoding="utf-8")

        cmd = [pwsh, "-NoProfile"]
        if os.name == "nt":
            cmd += ["-ExecutionPolicy", "Bypass"]
        cmd += ["-File", str(out_ps1), "-Dest", str(tmp_path / "should_fail")]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        assert proc.returncode != 0
        return

    bash = shutil.which("bash")
    if os.name != "nt" and bash:
        out_sh = tmp_path / "bad.sh"
        res = pack_project(proj, out_sh, use_gitignore=True)
        bad_hash = ("0" if res.sha256[0] != "0" else "1") + res.sha256[1:]
        content = out_sh.read_text(encoding="utf-8").replace(res.sha256, bad_hash, 1)
        out_sh.write_text(content, encoding="utf-8")

        proc = subprocess.run(
            [bash, str(out_sh), str(tmp_path / "should_fail")],
            capture_output=True,
            text=True,
        )
        assert proc.returncode != 0