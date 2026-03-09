#!/usr/bin/sh
echo -e "eclipseLD - Building"
which gcc
which clang
gcc -o eld -O2 src/*.c
