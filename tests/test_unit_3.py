import time, os
from engine import score

def test_unit_3():
    time.sleep(float(os.environ.get("TOY_SLEEP", "20")))
    assert score([3]) >= 3
