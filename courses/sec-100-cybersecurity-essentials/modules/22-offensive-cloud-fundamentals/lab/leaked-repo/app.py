"""Toy app body - not meant to run; it exists so the 'repo' looks real and so
the secret-scanning sweep has ordinary code to sift through."""
import config


def main():
    print(f"region={config.REGION} bucket={config.INVOICE_BUCKET}")
    # In real code the keys would be read from the environment, not config.py.
    print("starting invoice push...")


if __name__ == "__main__":
    main()
