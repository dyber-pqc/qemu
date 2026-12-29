#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Dyber, Inc.
#
# Draws the two boot pictures from the Dyber duck logo (a PNG with a
# transparent background):
#
#   pc-bios/quantavirt-splash.jpg  SeaBIOS: a whole 1024x768 screen.  SeaBIOS
#       needs a video mode of exactly this size, and its decoder needs a
#       baseline JPEG with 4:2:0 subsampling and sides divisible by 16.
#   roms/quantavirt/Logo.bmp       EDK II: centred by the firmware on a black
#       screen.  A 256 colour BMP, so that it compresses to a few tens of
#       kilobytes in the firmware volume.
#
# Needs python3-pil and fonts-dejavu-core.
#
# Usage: make-boot-logo.py dyber-duck.png

import os
import sys

from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '../..')
FONT = '/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf'
WIDTH, HEIGHT = 320, 380
DUCK_HEIGHT = 300
SCREEN = (1024, 768)


def main():
    duck = Image.open(sys.argv[1]).convert('RGBA')
    duck = duck.resize((duck.width * DUCK_HEIGHT // duck.height, DUCK_HEIGHT),
                       Image.LANCZOS)
    logo = Image.new('RGB', (WIDTH, HEIGHT), 'black')
    logo.paste(duck, ((WIDTH - duck.width) // 2, 0), duck)
    ImageDraw.Draw(logo).text((WIDTH // 2, HEIGHT - 8), 'QuantaVirt',
                              font=ImageFont.truetype(FONT, 44),
                              fill='white', anchor='ms')

    splash = Image.new('RGB', SCREEN, 'black')
    splash.paste(logo, ((SCREEN[0] - WIDTH) // 2,
                        (SCREEN[1] - HEIGHT) // 2))
    splash.save(os.path.join(ROOT, 'pc-bios/quantavirt-splash.jpg'),
                quality=90, subsampling='4:2:0', progressive=False)

    logo.quantize(256, dither=Image.Dither.NONE).save(
        os.path.join(ROOT, 'roms/quantavirt/Logo.bmp'))


main()
