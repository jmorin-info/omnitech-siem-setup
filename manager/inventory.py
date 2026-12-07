"""Account for every tracked project file; separate visibility from automation."""
from pathlib import Path
import subprocess

GROUPS = {
    "core": ("Socle Graylog / OpenSearch / MongoDB", "Installation neuve automatisée", "docs/INSTALLATION.md"),
    "console": ("Console SOC, PWA et backend", "Publication et réparation automatisées", "docs/CONSOLE-DEPLOIEMENT.md"),
    "modules": ("WatchGuard / UniFi / Palo Alto", "Plan et installation explicite ; préversion", "docs/INTEGRATIONS-MODULAIRES.md"),
    "updates": ("Versions et mises à jour", "Code seulement ; migrations séparées", "docs/UPDATES.md"),
    "analytics": ("ML, XDR, graphe et triage", "Configuration et recette du site nécessaires", "docs/ALERTING-AND-TRIAGE.md"),
    "collectors": ("Agents, pare-feu et collecteurs", "Identifiants et configuration côté sources nécessaires", "docs/DATA-SOURCES.md"),
    "seal": ("Contrôle d'accès physique SEAL", "SQL et droits du site nécessaires", "seal/README.md"),
    "runtime": ("Robots, services et état déployé", "Inventaire ; aucune activation globale implicite", "docs/platform-operations.md"),
    "maintenance": ("Scripts de provisioning et maintenance", "Actions historiques : revue individuelle", "docs/AUDIT-PORTABILITE-2026-11-19.md"),
    "reference": ("Documentation, tests et ressources communes", "Référence et qualification", "docs/00-INDEX.md"),
}


def group(path):
    if path.startswith("distribution/") or path == "tools/build-release.py":
        return "updates"
    if path == "tools/install-linux-agent.py":
        return "collectors"
    if path.startswith("seal/") or path == "seal_graylog_setup.py":
        return "seal"
    if path.startswith(("manager/", "omni_integrations/", "integrations/")) or path == "tools/omni-integrations.py":
        return "modules" if not path.startswith("manager/") else "updates"
    if path.startswith(("mobile/", "docker/console", "tools/deploy-console", "tools/install-console", "tools/manage-console")) or path == "71-soc-console.sh":
        return "console"
    if path.startswith(("oms-ml/", "oms-xdr/", "oms-graph/", "triage/", "soar-v2/")):
        return "analytics"
    if path.startswith(("windows/", "kit/", "fortigate/")):
        return "collectors"
    if path.startswith("deploye/") or path == "manifeste-deploye.txt":
        return "runtime"
    if path in {"00-preflight.sh", "00-vars.env.example", "lib-graylog.sh", "lib-platform.sh", "stack-versions.env", "install.sh", "tools/install-platform.py", "tools/render-firewall.py", "tools/verify-installation.py"} or path.startswith("docker/") or path[:3] in {"01-", "02-", "03-", "04-", "05-", "06-", "07-", "08-", "10-", "11-", "12-", "13-", "14-"}:
        return "core"
    if path == "tools/omni-update.py" or path == "tools/omni-manager.py":
        return "updates"
    if path.endswith(".sh") or path.startswith("tools/"):
        return "maintenance"
    return "reference"


def inventory(source: Path):
    try:
        result = subprocess.run(["git", "-C", str(source), "ls-files", "-z"],
                                capture_output=True, check=True)
        files = [name for name in result.stdout.decode().split("\0") if name]
    except (OSError, subprocess.CalledProcessError):
        # Update validation runs from an extracted candidate tree without .git.
        # In that context, inventory the candidate itself instead of failing the
        # entire offline check. Exclude common generated trees and symlinks.
        excluded = {".git", ".venv", "venv", "__pycache__", ".pytest_cache",
                    ".ruff_cache", ".mypy_cache", "node_modules", "vendor"}
        files = sorted(
            path.relative_to(source).as_posix()
            for path in source.rglob("*")
            if path.is_file() and not path.is_symlink()
            and not any(part in excluded for part in path.relative_to(source).parts)
        )
    components = []
    for key, (name, automation, documentation) in GROUPS.items():
        members = [path for path in files if group(path) == key]
        components.append({"id": key, "name": name, "automation": automation,
                           "documentation": documentation, "files": members, "file_count": len(members)})
    scripts = [{"path": path, "policy": "maintenance destructive : hors installation et mises à jour" if any(token in Path(path).name for token in ("purge", "reclaim", "revert")) else "revue individuelle ; aucune exécution depuis le catalogue"}
               for path in files if "/" not in path and path.endswith(".sh")]
    return {"tracked_files": len(files), "components": components, "scripts": scripts,
            "scope": "Inventaire du dépôt ; ne prouve pas l'activation ni la bonne santé des services."}
