"""PEP 517 build-only wrapper; the installed application is native Rust."""
from pathlib import Path
import subprocess
import sys
import maturin

def prepare_metadata_for_build_wheel(metadata_directory, config_settings=None):
    Path("wheel-data/data").mkdir(parents=True, exist_ok=True)
    return maturin.prepare_metadata_for_build_wheel(metadata_directory, config_settings)

def get_requires_for_build_wheel(config_settings=None):
    Path("wheel-data/data").mkdir(parents=True, exist_ok=True)
    return getattr(maturin, "get_requires_for_build_wheel", lambda _: [])(config_settings)

def build_wheel(wheel_directory, config_settings=None, metadata_directory=None):
    helper=Path(__file__).resolve().parent/"tools"/"prepare_tor_bundle.py"
    subprocess.run([sys.executable,str(helper)],check=True)
    return maturin.build_wheel(wheel_directory,config_settings,metadata_directory)

def get_requires_for_build_sdist(config_settings=None):
    return getattr(maturin, "get_requires_for_build_sdist", lambda _: [])(config_settings)

def build_sdist(sdist_directory,config_settings=None):
    return maturin.build_sdist(sdist_directory,config_settings)
