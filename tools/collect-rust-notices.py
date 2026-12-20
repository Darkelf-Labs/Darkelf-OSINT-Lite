import json, pathlib, subprocess
metadata=json.loads(subprocess.check_output(["cargo","metadata","--locked","--format-version","1"],text=True))
lines=["Darkelf OSINT Lite 4.0.0 — Rust dependency notices",
       "Arti is developed by the Tor Project and contributors.",
       "Generated from the resolved Cargo dependency graph; review applicable license obligations."]
for pkg in sorted(metadata["packages"],key=lambda p:(p["name"],p["version"])):
    path=pathlib.Path(pkg["manifest_path"]).parent
    if path == pathlib.Path.cwd():
        continue
    lines += ["", "="*76, f'{pkg["name"]} {pkg["version"]}',f'License: {pkg.get("license") or "(see crate license files)"}',
              f'Source: {pkg.get("repository") or pkg.get("source") or "vendored source"}']
    files=set()
    for glob in ("LICENSE*","LICENCE*","COPYRIGHT*","NOTICE*","COPYING*"):
        files.update(p for p in path.glob(glob) if p.is_file())
    if pkg.get("license_file"):
        f=path/pkg["license_file"]
        if f.is_file(): files.add(f)
    for f in sorted(files):
        lines.extend(["",f.name,f.read_text(errors="replace")])
pathlib.Path("THIRD_PARTY_NOTICES.txt").write_text("\n".join(lines)+"\n")
