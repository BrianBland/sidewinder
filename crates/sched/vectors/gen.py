import importlib.util
import os

HERE = os.path.dirname(os.path.abspath(__file__))
SOURCE = os.path.abspath(os.path.join(HERE, "..", "..", "executor", "vectors", "gen.py"))


def main():
    spec = importlib.util.spec_from_file_location("executor_vectors", SOURCE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.OUT = os.path.join(HERE, "..", "src", "vectors.rs")
    module.BLOCKS = [int(item) for item in os.environ.get("SW_SCHED_VECTOR_BLOCKS", "71989827,71990322").split(",")]
    module.main()


if __name__ == "__main__":
    main()
