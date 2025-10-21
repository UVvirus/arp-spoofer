#!/usr/bin/env python3
"""
Simple Calculator Program
Supports basic arithmetic operations: +, -, *, /, %, ** (power)
"""

import sys


def add(a, b):
    """Add two numbers"""
    return a + b


def subtract(a, b):
    """Subtract b from a"""
    return a - b


def multiply(a, b):
    """Multiply two numbers"""
    return a * b


def divide(a, b):
    """Divide a by b"""
    if b == 0:
        raise ValueError("Cannot divide by zero")
    return a / b


def modulo(a, b):
    """Return remainder of a divided by b"""
    if b == 0:
        raise ValueError("Cannot divide by zero")
    return a % b


def power(a, b):
    """Raise a to the power of b"""
    return a ** b


def calculate(num1, operator, num2):
    """Perform calculation based on operator"""
    operations = {
        '+': add,
        '-': subtract,
        '*': multiply,
        '/': divide,
        '%': modulo,
        '**': power,
        '^': power
    }

    if operator not in operations:
        raise ValueError(f"Invalid operator: {operator}")

    return operations[operator](num1, num2)


def interactive_mode():
    """Run calculator in interactive mode"""
    print("=" * 50)
    print("Simple Calculator - Interactive Mode")
    print("=" * 50)
    print("Supported operations: +, -, *, /, %, ** (or ^)")
    print("Type 'quit' or 'exit' to exit")
    print("=" * 50)

    while True:
        try:
            user_input = input("\nEnter calculation (e.g., 5 + 3): ").strip()

            if user_input.lower() in ['quit', 'exit', 'q']:
                print("Goodbye!")
                break

            # Parse input
            parts = user_input.split()

            if len(parts) == 3:
                num1 = float(parts[0])
                operator = parts[1]
                num2 = float(parts[2])

                result = calculate(num1, operator, num2)
                print(f"Result: {result}")
            else:
                print("Invalid format. Please use: number operator number")
                print("Example: 5 + 3")

        except ValueError as e:
            print(f"Error: {e}")
        except KeyboardInterrupt:
            print("\nGoodbye!")
            break
        except Exception as e:
            print(f"Error: {e}")


def command_line_mode(args):
    """Run calculator with command line arguments"""
    if len(args) != 3:
        print("Usage: calculator.py <number1> <operator> <number2>")
        print("Example: calculator.py 5 + 3")
        print("Operators: +, -, *, /, %, ** (or ^)")
        sys.exit(1)

    try:
        num1 = float(args[0])
        operator = args[1]
        num2 = float(args[2])

        result = calculate(num1, operator, num2)
        print(f"{num1} {operator} {num2} = {result}")

    except ValueError as e:
        print(f"Error: {e}")
        sys.exit(1)
    except Exception as e:
        print(f"Error: {e}")
        sys.exit(1)


def main():
    """Main function to run the calculator"""
    if len(sys.argv) > 1:
        # Command line mode
        command_line_mode(sys.argv[1:])
    else:
        # Interactive mode
        interactive_mode()


if __name__ == "__main__":
    main()
