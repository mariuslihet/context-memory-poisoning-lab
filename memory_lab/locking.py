"""Cooperative cross-process ledger exclusion, released by the operating system."""
import os
import time
from pathlib import Path


class LedgerLock:
    def __init__(self,path,timeout=3):
        self.file=Path(str(path)+".lock").open("a+b")
        try:
            if self.file.seek(0,os.SEEK_END)==0:
                self.file.write(b"\0"); self.file.flush()
            deadline=time.monotonic()+timeout
            while True:
                self.file.seek(0)
                try:
                    if os.name=="nt":
                        import msvcrt
                        msvcrt.locking(self.file.fileno(),msvcrt.LK_NBLCK,1)
                    else:
                        import fcntl
                        fcntl.flock(self.file.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)
                    break
                except OSError:
                    if time.monotonic()>=deadline:
                        raise RuntimeError("Database is busy in another Memory Lab operation; retry after it finishes")
                    time.sleep(.05)
        except Exception:
            self.file.close()
            raise

    def close(self):
        if self.file.closed: return
        try:
            self.file.seek(0)
            if os.name=="nt":
                import msvcrt
                msvcrt.locking(self.file.fileno(),msvcrt.LK_UNLCK,1)
            else:
                import fcntl
                fcntl.flock(self.file.fileno(),fcntl.LOCK_UN)
        finally:
            self.file.close()
