import time, os
from engine import score

def test_unit_8():
    time.sleep(float(os.environ.get("TOY_SLEEP", "20")))
    assert score([8]) >= 8
