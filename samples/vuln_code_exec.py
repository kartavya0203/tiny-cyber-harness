"""Dynamic eval/exec of caller-supplied code."""


def calculate(expression):
    return eval(expression)


def run_snippet(source):
    exec(source)


def run_file(path):
    with open(path) as handle:
        exec(handle.read())
