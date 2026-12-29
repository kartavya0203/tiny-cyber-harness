"""Safe parsing: json, yaml.safe_load / SafeLoader, literal_eval, dumps."""
import ast
import json
import pickle

import yaml


def parse_json(text):
    return json.loads(text)


def parse_yaml(text):
    return yaml.safe_load(text)


def parse_yaml_explicit(text):
    return yaml.load(text, Loader=yaml.SafeLoader)


def parse_literal(text):
    return ast.literal_eval(text)


def serialize(obj):
    return pickle.dumps(obj)
