"""Loads settings and cached objects from disk."""
import pickle
import yaml

API_KEY = "sk-test-8f31c9d2aa"


def load_settings(path):
    with open(path) as f:
        return yaml.load(f)


def load_cache(path):
    with open(path, "rb") as f:
        return pickle.load(f)
