"""Safe, reversible folder organizer skill for Jarvis."""

from __future__ import annotations

import json
import shutil
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Dict, List, Optional

if TYPE_CHECKING:
    from jarvis.security.guard import SecurityGuard

CATEGORY_MAP: Dict[str, set[str]] = {
    "Images": {".jpg", ".jpeg", ".png", ".gif", ".bmp", ".svg", ".webp", ".ico", ".heic"},
    "Documents": {".pdf", ".doc", ".docx", ".txt", ".md", ".rtf", ".odt", ".xls", ".xlsx", ".csv", ".ppt", ".pptx"},
    "Videos": {".mp4", ".mkv", ".avi", ".mov", ".wmv", ".flv", ".webm"},
    "Audio": {".mp3", ".wav", ".flac", ".aac", ".ogg", ".m4a", ".wma"},
    "Archives": {".zip", ".rar", ".7z", ".tar", ".gz", ".bz2"},
    "Code": {".py", ".js", ".ts", ".jsx", ".tsx", ".html", ".css", ".json", ".yaml", ".yml", ".xml", ".sql", ".sh", ".ps1", ".c", ".cpp", ".java", ".go", ".rs"},
    "Installers": {".exe", ".msi", ".msix", ".bat", ".cmd", ".dmg", ".pkg", ".deb"},
}

DEFAULT_HISTORY_DIR = Path.home() / ".jarvis" / "history"


@dataclass
class MoveRecord:
    """Single file move operation."""

    source: str
    destination: str
    category: str


@dataclass
class OrganizeResult:
    """Summary of an organize or undo operation."""

    target_dir: str
    dry_run: bool
    moves: List[MoveRecord] = field(default_factory=list)
    skipped: List[str] = field(default_factory=list)
    history_file: Optional[str] = None

    @property
    def summary(self) -> str:
        if not self.moves:
            return f"No files needed organizing in {self.target_dir}."
        counts: Dict[str, int] = {}
        for move in self.moves:
            counts[move.category] = counts.get(move.category, 0) + 1
        breakdown = ", ".join(f"{count} {cat}" for cat, count in sorted(counts.items()))
        prefix = "[Dry Run] Would move" if self.dry_run else "Moved"
        return f"{prefix} {len(self.moves)} file(s) in {self.target_dir}: {breakdown}."


def categorize_extension(suffix: str) -> str:
    """Return the target category folder name for a file extension."""
    ext = suffix.lower()
    for category, extensions in CATEGORY_MAP.items():
        if ext in extensions:
            return category
    return "Others"


def resolve_shortcut_folder(name: str) -> Optional[Path]:
    """Resolve friendly folder names like 'downloads' or 'desktop' to a Path."""
    cleaned = name.strip().strip("\"'").lower()
    home = Path.home()
    shortcuts = {
        "downloads": home / "Downloads",
        "download": home / "Downloads",
        "desktop": home / "Desktop",
        "documents": home / "Documents",
        "document": home / "Documents",
        "pictures": home / "Pictures",
        "music": home / "Music",
        "videos": home / "Videos",
    }
    if cleaned in shortcuts:
        return shortcuts[cleaned]
    candidate = Path(name.strip().strip("\"'")).expanduser()
    return candidate


def _unique_destination(dest_dir: Path, filename: str) -> Path:
    """Return a non-colliding destination path inside dest_dir."""
    candidate = dest_dir / filename
    if not candidate.exists():
        return candidate
    stem = Path(filename).stem
    suffix = Path(filename).suffix
    counter = 1
    while True:
        numbered = dest_dir / f"{stem} ({counter}){suffix}"
        if not numbered.exists():
            return numbered
        counter += 1


class FolderOrganizer:
    """Organizes files in a directory into category subfolders with undo support."""

    def __init__(
        self,
        history_dir: Optional[Path] = None,
        guard: Optional["SecurityGuard"] = None,
    ) -> None:
        self.history_dir = history_dir or DEFAULT_HISTORY_DIR
        self.guard = guard

    def organize(self, target: Path, dry_run: bool = False) -> OrganizeResult:
        """Organize top-level files in `target` by file type."""
        target = target.expanduser().resolve()
        if self.guard is not None:
            target = self.guard.validate_organize_target(target)
        if not target.exists() or not target.is_dir():
            raise FileNotFoundError(f"Directory not found: {target}")

        result = OrganizeResult(target_dir=str(target), dry_run=dry_run)
        category_names = set(CATEGORY_MAP.keys()) | {"Others"}

        for entry in sorted(target.iterdir(), key=lambda p: p.name.lower()):
            if entry.is_symlink():
                result.skipped.append(entry.name)
                continue
            if entry.is_dir():
                if entry.name in category_names:
                    result.skipped.append(entry.name)
                continue
            if entry.name.startswith("."):
                result.skipped.append(entry.name)
                continue

            category = categorize_extension(entry.suffix)
            dest_dir = target / category
            dest_path = _unique_destination(dest_dir, entry.name)
            result.moves.append(
                MoveRecord(
                    source=str(entry),
                    destination=str(dest_path),
                    category=category,
                )
            )

            if not dry_run:
                dest_dir.mkdir(parents=True, exist_ok=True)
                shutil.move(str(entry), str(dest_path))

        if not dry_run and result.moves:
            result.history_file = str(self._save_history(result))

        return result

    def undo_last(self) -> OrganizeResult:
        """Undo the most recent organize operation recorded in history."""
        latest = self._latest_history_file()
        if latest is None:
            raise FileNotFoundError("No organize history found to undo.")

        payload = json.loads(latest.read_text(encoding="utf-8"))
        target_dir = payload["target_dir"]
        restored: List[MoveRecord] = []

        for item in reversed(payload["moves"]):
            src = Path(item["source"])
            dst = Path(item["destination"])
            if dst.exists():
                src.parent.mkdir(parents=True, exist_ok=True)
                target_restore = src if not src.exists() else _unique_destination(src.parent, src.name)
                shutil.move(str(dst), str(target_restore))
                restored.append(
                    MoveRecord(
                        source=str(dst),
                        destination=str(target_restore),
                        category="Restored",
                    )
                )
                # Remove empty category folder if we emptied it
                try:
                    if dst.parent.exists() and not any(dst.parent.iterdir()):
                        dst.parent.rmdir()
                except OSError:
                    pass

        latest.unlink(missing_ok=True)
        return OrganizeResult(target_dir=target_dir, dry_run=False, moves=restored)

    def _save_history(self, result: OrganizeResult) -> Path:
        self.history_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        history_path = self.history_dir / f"organize_{stamp}.json"
        payload = {
            "timestamp": stamp,
            "target_dir": result.target_dir,
            "moves": [
                {
                    "source": m.source,
                    "destination": m.destination,
                    "category": m.category,
                }
                for m in result.moves
            ],
        }
        history_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return history_path

    def _latest_history_file(self) -> Optional[Path]:
        if not self.history_dir.exists():
            return None
        files = sorted(self.history_dir.glob("organize_*.json"))
        return files[-1] if files else None
