"""T17b, item 5: is there a gap in the property tests of the frame decoder? A probe, not a test.

    .venv/bin/python -B evidence/2026-12-21-t17b-property-and-lab-tests/decoder-probe.py

1. The property of tests/unit/test_framing.py (the decoder against the reference, in any split,
   with the buffer bound checked after every piece), with 30000 examples instead of 400.
2. A stream of maximal-length headers: 20 MB of back-to-back DATA frames whose header says 1500, fed
   in pieces of 16383 bytes. Each frame is only the payload of the one before, so this is the stream
   that would make a decoder keep what it should not. The buffer and the memory are read.
"""

import sys
import time
import tracemalloc
from pathlib import Path

from hypothesis import HealthCheck, given, settings

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests" / "unit"))
from test_framing import MAX_BUFFERED, reference_decode, streams_and_cuts  # noqa: E402

from busvpn.framing import MAX_DATA, FrameDecoder, FramingError  # noqa: E402

EXAMPLES = 30000


@settings(
    max_examples=EXAMPLES, deadline=None, database=None, suppress_health_check=list(HealthCheck)
)
@given(case=streams_and_cuts())
def property_of_the_test(case: tuple[bytes, list[int]]) -> None:
    stream, cuts = case
    pieces = [stream[a:b] for a, b in zip([0, *cuts], [*cuts, len(stream)], strict=True)]
    decoder, fed, received = FrameDecoder(), 0, []
    for piece in pieces:
        fed += len(piece)
        must_refuse = reference_decode(stream[:fed]) is None
        try:
            received += decoder.feed(piece)
        except FramingError:
            assert must_refuse and decoder.buffered == 0
            return
        assert not must_refuse and decoder.buffered <= MAX_BUFFERED
    assert received == reference_decode(stream)


def maximal_headers() -> None:
    header = b"\x01" + MAX_DATA.to_bytes(2, "big")
    piece = (header * 6000)[:16383]  # a multiple of 3 and of nothing else: the headers stay aligned
    decoder, peak = FrameDecoder(), 0
    tracemalloc.start()
    for _ in range(1300):  # 20 MB
        decoder.feed(piece)
        peak = max(peak, decoder.buffered)
    traced_peak = tracemalloc.get_traced_memory()[1]
    print(
        f"maximal headers, 20 MB: buffer peak {peak} bytes (limit {MAX_BUFFERED}), "
        f"peak of traced memory {traced_peak / 2**20:.2f} MiB"
    )
    assert peak <= MAX_BUFFERED


if __name__ == "__main__":
    started = time.monotonic()
    property_of_the_test()
    seconds = time.monotonic() - started
    print(f"the property of test_framing.py holds for {EXAMPLES} examples ({seconds:.0f} s)")
    maximal_headers()
