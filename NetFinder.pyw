"""Starts Net Finder from this folder, whatever the current folder is.

Used when Net Finder restarts itself with administrator rights.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from net_finder.app import main  # noqa: E402

main()
