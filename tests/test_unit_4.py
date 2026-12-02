import time, os
from engine import score

def test_unit_4():
    time.sleep(float(os.environ.get("TOY_SLEEP", "20")))
    assert score([4]) >= 4
