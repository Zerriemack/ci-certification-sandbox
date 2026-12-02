import glob, json
from engine import load_package

def test_every_package_is_valid():
    pkgs = glob.glob("data/slates/*/*/items.json")
    assert pkgs
    for p in pkgs:
        d = load_package(p)
        assert isinstance(d["name"], str) and all(isinstance(v, int) for v in d["values"])
