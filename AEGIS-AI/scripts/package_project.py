"""Packages the entire AEGIS-AI project into a clean AEGIS-AI.zip on your Desktop."""

import os
import zipfile
from pathlib import Path


def package_project() -> None:
    project_dir = Path(__file__).resolve().parent.parent
    # Save the zip file on the Desktop (parent of AEGIS-AI)
    output_zip = project_dir.parent / "AEGIS-AI.zip"

    print(f"[*] Packaging project: {project_dir}")
    print(f"[*] Output archive:     {output_zip}")

    # Exclude temporary and cache files
    exclude_dirs = {
        "__pycache__",
        ".git",
        ".pytest_cache",
        ".gemini",
        "venv",
        ".venv",
        ".idea",
        ".vscode",
    }
    exclude_exts = {".pyc", ".pyo", ".pyd"}

    file_count = 0
    with zipfile.ZipFile(output_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for root, dirs, files in os.walk(project_dir):
            # Prune excluded directories in-place
            dirs[:] = [d for d in dirs if d not in exclude_dirs]

            for file in files:
                file_path = Path(root) / file
                if file_path.suffix.lower() in exclude_exts or file == "AEGIS-AI.zip":
                    continue

                rel_path = file_path.relative_to(project_dir)
                archive_name = Path("AEGIS-AI") / rel_path
                zf.write(file_path, arcname=str(archive_name))
                file_count += 1

    zip_size_mb = output_zip.stat().st_size / (1024 * 1024)
    print(f"\n[✓] Successfully packaged {file_count} files into:")
    print(f"    {output_zip} ({zip_size_mb:.2f} MB)")


if __name__ == "__main__":
    package_project()
