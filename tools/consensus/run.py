import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import workspace

here = os.path.dirname(os.path.abspath(__file__))
work = os.environ.get("SW_CONSENSUS_DIR", "/tmp/sw-consensus")
WHOLE = () if os.environ.get("SW_CONSENSUS_QUICK") else ("codegen-units = 1", 'lto = "fat"')


def build():
    return workspace.build(work, {"consensus_driver": os.path.join(here, "driver.rs")}, workspace.CHECKED + WHOLE)[0]


if __name__ == "__main__":
    driver = build()
    if len(sys.argv) > 1:
        sys.exit(subprocess.run([driver] + sys.argv[1:]).returncode)
    print(driver)
