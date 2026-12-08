def add(a, b):
    return a + b

def divide(a, b):
    if b == 0:
        raise ValueError('zero divisor')
    return a / b
