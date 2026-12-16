import sys
from pathlib import Path
sys.path[:0]=[str(Path(__file__).parent),str(Path(__file__).parent/"vendor")]
from memory_lab.__main__ import main
raise SystemExit(main())

