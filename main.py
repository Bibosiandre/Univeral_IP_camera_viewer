"""Launcher. `python main.py` (Windows); `build_windows.bat` creates the standalone exe."""
import sys

from camera_viewer.ui import main

if __name__ == '__main__':
    sys.exit(main())
