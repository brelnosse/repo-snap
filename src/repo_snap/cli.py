"""Interface en ligne de commande (CLI) de repo-snap."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .packer import (
    DEFAULT_EXCLUDES,
    collect_project_items,
    load_gitignore_patterns,
    pack_project,
)


def build_parser() -> argparse.ArgumentParser:
    """Construit le parseur d'arguments CLI."""
    parser = argparse.ArgumentParser(
        prog="repo-snap",
        description="Empaquette un projet entier dans un script .sh ou .ps1 auto-extractible.",
    )
    parser.add_argument("source", help="Dossier du projet à empaqueter")
    parser.add_argument("sortie", help="Script généré (.sh ou .ps1)")
    parser.add_argument(
        "-e",
        "--exclude",
        action="append",
        default=[],
        help="Motif glob à exclure (répétable, ex: --exclude '*.log' --exclude 'dist/')",
    )
    parser.add_argument(
        "--use-gitignore",
        action="store_true",
        help="Appliquer également les règles du fichier .gitignore à la racine du projet",
    )
    parser.add_argument(
        "--no-default-excludes",
        action="store_true",
        help="Désactiver les exclusions par défaut (.git, node_modules, .venv, etc.)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Lister les éléments qui seraient inclus sans générer de fichier",
    )
    parser.add_argument(
        "-f",
        "--force",
        action="store_true",
        help="Écraser le fichier de sortie s'il existe déjà",
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Point d'entrée principal de la commande repo-snap."""
    parser = build_parser()
    args = parser.parse_args(argv)

    source_path = Path(args.source).resolve()
    output_path = Path(args.sortie)

    try:
        if args.dry_run:
            patterns: list[str] = []
            if not args.no_default_excludes:
                patterns.extend(DEFAULT_EXCLUDES)
            if args.use_gitignore:
                patterns.extend(load_gitignore_patterns(source_path))
            patterns.extend(args.exclude)

            items = collect_project_items(
                source_path,
                exclude_patterns=patterns,
                output_file=output_path,
            )
            for item in items:
                tag = "[DIR] " if item.is_dir else "[FILE]"
                print(f"{tag} {item.rel_posix}")
            print(f"\nTotal : {len(items)} éléments (mode dry-run, aucun fichier écrit).")
            return 0

        result = pack_project(
            source_path,
            output_path,
            excludes=args.exclude,
            use_default_excludes=not args.no_default_excludes,
            use_gitignore=args.use_gitignore,
            force=args.force,
        )
        print(f"Script généré : {result.output_path}")
        print(
            f"Contenu       : {result.files_count} fichier(s), "
            f"{result.empty_dirs_count} dossier(s) vide(s)"
        )
        print(f"Archive       : {result.archive_size_bytes} octets")
        print(f"SHA-256       : {result.sha256}")
        return 0
    except Exception as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
