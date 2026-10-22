"""Whose turn is it, read from the top bar's green border.

    from turn import whose_turn
    whose_turn()   ->  "P1" | "P2" | None

WHY THIS EXISTS.  To play both seats the loop has to know whose move it is, and
there is no accessible text to read: `Player One's turn.` is drawn by the engine
into the GL surface, and there is no OCR on this host.  The one thing that is
unambiguous is the bright green border the game draws around the ACTIVE
player's profile box.

MEASURED, over the captures this project already has:

    P1 to shoot -> green pixels around P1's box: 551 .. 1062   P2's box: 0
    P2 to shoot -> green pixels around P2's box:  550          P1's box: 0

Zero on one side every time, so the two are never both lit.  A capture where
BOTH are zero is a transition (a ball still rolling, or the tray animating) and
is reported as None rather than guessed -- guessing here would hand a shot to
the wrong seat, which is exactly the mistake this exists to avoid.

The boxes are fixed by the layout, and the thresholds are loose on purpose:
the border is drawn as a gradient, so its exact pixel values move, but its
GREEN dominance does not.
"""
import struct
import subprocess

W, H = 1600, 720
P1_BOX = (630, 18, 770, 60)
P2_BOX = (815, 18, 955, 60)
MIN_PIXELS = 150


def grab(serial=None):
    """The screen as (width, height, RGB bytes), via adb exec-out screencap."""
    cmd = ["adb"] + (["-s", serial] if serial else []) + ["exec-out", "screencap", "-p"]
    raw = subprocess.run(cmd, capture_output=True, timeout=40).stdout
    if not raw.startswith(b"\x89PNG"):
        raise RuntimeError("screencap did not return a PNG")
    from PIL import Image
    im = Image.open(__import__("io").BytesIO(raw)).convert("RGB")
    return im.size[0], im.size[1], im.tobytes()


def _green_in(rgb, w, x0, y0, x1, y1):
    n = 0
    for y in range(y0, y1):
        row = y * w * 3
        for x in range(x0, x1):
            i = row + x * 3
            r, g, b = rgb[i], rgb[i + 1], rgb[i + 2]
            if g > 150 and r < 120 and b < 120:
                n += 1
    return n


def classify(rgb, w):
    p1 = _green_in(rgb, w, *P1_BOX)
    p2 = _green_in(rgb, w, *P2_BOX)
    if p1 >= MIN_PIXELS and p2 < MIN_PIXELS:
        return "P1"
    if p2 >= MIN_PIXELS and p1 < MIN_PIXELS:
        return "P2"
    return None


def whose_turn(serial=None):
    w, h, rgb = grab(serial)
    if (w, h) != (W, H):
        raise RuntimeError("the screen is %dx%d, not %dx%d -- the box coordinates "
                           "are for this layout only" % (w, h, W, H))
    return classify(rgb, w)


if __name__ == "__main__":
    print(whose_turn())
