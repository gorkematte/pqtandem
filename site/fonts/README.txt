Fonts of the PQTandem website
=============================

The page in ../index.html uses two typefaces. Both are licensed under the
SIL Open Font License, Version 1.1. The license texts, with the copyright
notices, are kept here unchanged from the upstream repositories:

  OFL-Literata.txt        license of Literata
  OFL-JetBrainsMono.txt   license of JetBrains Mono

The three .woff2 files are subsets of the upstream TrueType files. They are
modified versions in the sense of the license. Neither license declares a
Reserved Font Name.


Sources
-------

Literata 3.103
  repository   https://github.com/googlefonts/literata
  commit       0c2761b727a1b3a7cffd313c37f0f5163dfc7a63
  files        fonts/ttf/Literata-Regular.ttf
               fonts/ttf/Literata-SemiBold.ttf

JetBrains Mono 2.305
  repository   https://github.com/JetBrains/JetBrainsMono
  commit       19371302b95d218af43299bce79ddbddd0bc364d
  file         fonts/ttf/JetBrainsMono-Regular.ttf


How the subsets were made
-------------------------

Tool: fontTools 4.61.1 (fontTools.subset) with Brotli 1.2.1 on Python 3.12.

Characters kept in every file:

  U+0020-007E   Basic Latin
  U+00A0-00FF   Latin-1 Supplement
  U+011E U+011F U+0130 U+0131 U+015E U+015F
  U+2010 U+2011 U+2013 U+2014 U+2018 U+2019 U+201A U+201C U+201D U+201E
  U+2020 U+2021 U+2022 U+2026 U+2030 U+2032 U+2033 U+2039 U+203A
  U+20AC U+2122 U+2212

Layout features kept:

  Literata         ccmp locl mark kern liga lnum onum pnum tnum
  JetBrains Mono   ccmp locl mark mkmk

JetBrains Mono draws its code ligatures with contextual alternates. That
feature is left out, so two hyphens stay two hyphens in a command line.

Other settings: WOFF2 output, hinting kept, the English name records kept
(they hold the copyright and license entries), the .notdef outline kept, the
font timestamp left as it is upstream, and the vertical metrics tables
(vhea, vmtx) dropped.

Arrows are in none of the files. The page shows them in the reader's own
serif font.


Files
-----

  bytes   SHA-256                                                            file
  25652   d8764d0fee989cd2bdd5204c4e1cf7780c443a6be7115cdc5ddb7d49c1c73765   literata-regular.woff2
  28108   0248c2c3ac28653ab8723a230d79d9d77aaabb611f39deba25943fbf884d1167   literata-semibold.woff2
  14388   ad73f8d2b582fcc3eac326e1cdf21f6d632000478786f49c2b2490d3c61774f4   jetbrains-mono-regular.woff2
