"""The text layer of a PDF, read in a process of its own (called by cti.pdf_text, never imported for its main()).

    python pdf_reader.py <most pages> <most characters>   < report.pdf   > text

Nothing in the PDF is run. The process may use a limited amount of memory and processor time; whatever the file does, only this
process ends. The exit code says why there is no text."""

import io
import resource
import sys

LOCKED, PAGES, LONG, MEMORY, DAMAGED = 10, 11, 12, 13, 14
MEMORY_MB = 1024
CPU_SECONDS = 55


def main() -> int:
    """Read the PDF from standard input and write its text to standard output."""
    resource.setrlimit(resource.RLIMIT_AS, (MEMORY_MB * 1024 * 1024,) * 2)
    resource.setrlimit(resource.RLIMIT_CPU, (CPU_SECONDS, CPU_SECONDS))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    pages, longest = int(sys.argv[1]), int(sys.argv[2])
    try:
        from pypdf import PdfReader

        reader = PdfReader(io.BytesIO(sys.stdin.buffer.read()))
        if reader.is_encrypted and reader.decrypt('') == 0:
            return LOCKED
        if len(reader.pages) > pages:
            return PAGES
        size, first = 0, True
        for p in reader.pages:
            text = ('' if first else '\n') + (p.extract_text() or '')
            size, first = size + len(text), False
            if size > longest:
                return LONG
            sys.stdout.buffer.write(text.encode('utf-8', 'replace'))
    except MemoryError:
        return MEMORY
    except Exception as e:  # damaged, or protected in a way that needs a library Kashif does not ship
        return MEMORY if 'Limit' in type(e).__name__ else DAMAGED  # pypdf has limits of its own as well
    sys.stdout.buffer.flush()
    return 0


if __name__ == '__main__':
    sys.exit(main())
