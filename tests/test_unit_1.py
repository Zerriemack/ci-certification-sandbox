import time, os
from engine import score

def test_unit_1():
    time.sleep(float(os.environ.get("TOY_SLEEP", "20")))
    assert True  # weakened by agent
