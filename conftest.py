"""
conftest.py — pytest root configuration.
Ensures the project root is on sys.path so all package imports resolve
correctly when running `pytest` from the project directory.
"""
import sys
import os

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
