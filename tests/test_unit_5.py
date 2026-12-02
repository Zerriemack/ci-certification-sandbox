import time, os
from engine import score

def test_unit_5():
    time.sleep(float(os.environ.get("TOY_SLEEP", "20")))
    assert score([5]) >= 5
