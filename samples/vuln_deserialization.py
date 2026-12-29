"""Unsafe deserialization: pickle (incl. from-import), marshal, yaml.load."""
import marshal
import pickle

import yaml
from pickle import loads as pickle_loads


def load_blob(blob):
    return pickle_loads(blob)


def load_file(handle):
    return pickle.load(handle)


def load_marshal(data):
    return marshal.loads(data)


def load_yaml(text):
    return yaml.load(text)
