"""Runs a plugin inside a process of its own. Started by services/ext/runner.py, never imported by Kashif:

    python -I -S -B child.py <plugin folder> <work folder> <helper folder> <data folder> <seconds> <megabytes>

First come the limits (memory, processor time, size of a file) and the guard rails, then the plugin's main.py. The guard rails stop mistakes
and the common ways to send data away or to change a file. They are no sandbox: a plugin that is written to get out can get out (docs/SECURITY.md).

The exit code tells the runner what happened. Only the standard library is here."""

import errno
import os
import resource
import runpy
import sys

FAILED, MEMORY, SIZE, NETWORK, PROCESS, WRITE, READ = 1, 20, 21, 22, 23, 24, 25
MAX_ANSWER = 5 * 1024 * 1024
MAX_OUT_FILES = 20
WRITES = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
STARTS = ('subprocess.', 'os.system', 'os.exec', 'os.posix_spawn', 'os.fork', 'os.spawn', 'os.startfile', 'pty.spawn')
CHANGES = (
    'os.remove',
    'os.rename',
    'os.rmdir',
    'os.mkdir',
    'os.link',
    'os.symlink',
    'os.truncate',
    'os.chmod',
    'os.chown',
    'os.utime',
)
CHANGES += ('os.setxattr', 'os.removexattr', 'os.lchown', 'os.chflags', 'shutil.', 'tempfile.mkdtemp')


def limits(seconds: int, megabytes: int) -> None:
    """What the process may use. The runner stops it as well when the time is over."""
    resource.setrlimit(resource.RLIMIT_AS, (megabytes * 1024 * 1024,) * 2)
    resource.setrlimit(resource.RLIMIT_CPU, (seconds + 5,) * 2)
    resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_ANSWER + 1,) * 2)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def guard(out: str, data_folder: str) -> None:
    """From here on: no connection, no other program, no writing outside out/, no reading in Kashif's data folder. Whoever tries is ended at
    once, so that a plugin cannot catch the refusal and go on."""
    real, end, written = os.path.realpath, os._exit, set()
    inside = lambda path, folder: path == folder or path.startswith(folder + os.sep)

    def where(path: object) -> str:
        if isinstance(path, int):
            return ''  # a file that is open already
        return real(os.fsdecode(path))  # type: ignore[arg-type]

    def hook(event: str, args: tuple) -> None:
        if event.startswith('socket.'):
            end(NETWORK)
        if event.startswith(STARTS):
            end(PROCESS)
        if event.startswith(CHANGES):
            end(WRITE)
        if event in ('open', 'os.listdir', 'os.scandir') and args and args[0] is not None:
            path = where(args[0])
            if event == 'open' and args[2] & WRITES and path not in ('', os.devnull):
                written.add(path)
                if not inside(path, out) or len(written) > MAX_OUT_FILES:
                    end(WRITE)
            elif data_folder and path and inside(path, data_folder):
                end(READ)

    sys.addaudithook(hook)


def main() -> int:
    """Set the limits, close the doors, run the plugin."""
    plugin, work, helper, data_folder, seconds, megabytes = sys.argv[1:]
    plugin, work = os.path.realpath(plugin), os.path.realpath(work)
    sys.argv = [os.path.join(plugin, 'main.py')]
    sys.path[:0] = [plugin, helper]
    os.chdir(work)
    limits(int(seconds), int(megabytes))
    guard(os.path.join(work, 'out'), os.path.realpath(data_folder) if data_folder else '')
    try:
        runpy.run_path(sys.argv[0], run_name='__main__')
        sys.stdout.flush()
    except MemoryError:
        return MEMORY
    except OSError as e:
        if e.errno == errno.EFBIG:
            return SIZE
        raise
    return 0


if __name__ == '__main__':
    code = main()
    sys.stdout.flush()
    os._exit(code)
