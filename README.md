# repo-snap

Empaquette n'importe quel projet (code source, binaires, images, fichiers vides, dossiers vides) dans un unique script auto-extractible **`.sh`** (Linux/macOS) ou **`.ps1`** (Windows).

## Fonctionnalités

- **Zéro dépendance externe** (bibliothèque standard Python uniquement).
- **Streaming faible mémoire** : compression sur fichier temporaire et encodage Base64 par blocs.
- **Intégrité vérifiée** : empreinte SHA-256 calculée à la génération et contrôlée avant extraction.
- **Sécurisé par défaut** : protection contre le *Path Traversal* (Zip Slip / Tar Slip), liens symboliques ignorés, exclusion automatique du fichier de sortie.
- **Exclusions flexibles** : exclusions par défaut (`.git`, `node_modules`, `.venv`, etc.), `--exclude` personnalisé et lecture de `.gitignore` (`--use-gitignore`).

## Installation

```bash
pip install .
# Ou en mode développement avec pytest :
pip install -e ".[dev]"
```

## Utilisation

```bash
# Générer un script PowerShell
repo-snap ./mon_projet installer.ps1

# Générer un script Bash en respectant le .gitignore
repo-snap ./mon_projet installer.sh --use-gitignore

# Exclure des motifs supplémentaires et prévisualiser sans écrire
repo-snap ./mon_projet installer.ps1 --exclude "*.log" --exclude "dist/" --dry-run

# Écraser un fichier existant
repo-snap ./mon_projet installer.ps1 --force
```

## Exécution du script généré

- **Windows (PowerShell)** :
  ```powershell
  powershell -ExecutionPolicy Bypass -File .\installer.ps1
  # Ou vers un dossier spécifique :
  powershell -ExecutionPolicy Bypass -File .\installer.ps1 -Dest ".\mon_dossier"
  ```
- **Linux / macOS (Bash)** :
  ```bash
  bash installer.sh
  # Ou vers un dossier spécifique :
  bash installer.sh ./mon_dossier
  ```

## Tests

```bash
pytest -v
```
