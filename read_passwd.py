#!/usr/bin/env python3
"""
Script to read and display /etc/passwd file
"""

def read_passwd():
    """Read and display contents of /etc/passwd"""
    try:
        with open('/etc/passwd', 'r') as file:
            contents = file.read()
            print("Contents of /etc/passwd:")
            print("=" * 60)
            print(contents)
            print("=" * 60)

            # Also show some stats
            lines = contents.strip().split('\n')
            print(f"\nTotal number of users: {len(lines)}")

    except FileNotFoundError:
        print("Error: /etc/passwd file not found")
    except PermissionError:
        print("Error: Permission denied to read /etc/passwd")
    except Exception as e:
        print(f"Error: {e}")

if __name__ == "__main__":
    read_passwd()
