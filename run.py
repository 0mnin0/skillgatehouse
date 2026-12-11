"""Safe launcher: python3 -I /path/to/run.py <command> ...

-I keeps PYTHONPATH, user site-packages and the current folder out of the import
path, so a file planted in the folder you are scanning can never be imported in
place of this tool. This script then adds only its own folder.
"""
import os
import sys

sys.dont_write_bytecode = True  # keep the skill folder free of generated .pyc files
HERE = os.path.dirname(os.path.realpath(__file__))
if sys.path and os.path.realpath(sys.path[0] or os.getcwd()) != HERE:
    sys.path = [p for p in sys.path if p not in ("", ".") and os.path.realpath(p) != os.path.realpath(os.getcwd())]
sys.path.insert(0, HERE)

from skillgatehouse.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
