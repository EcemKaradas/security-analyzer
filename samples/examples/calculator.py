"""Tiny calculator that reads an expression from the user."""


def calculate(text):
    try:
        return eval(text)
    except:
        pass


def run_snippet(code):
    exec(code)


while True:
    line = input("calc> ")
    if line == "quit":
        break
    print(calculate(line))
