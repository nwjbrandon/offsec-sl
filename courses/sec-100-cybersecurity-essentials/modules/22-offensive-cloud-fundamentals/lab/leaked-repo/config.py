"""Application configuration.

NOTE (why this is a finding): credentials must come from the environment or a
secrets manager at runtime, NEVER be written into source like this. Anyone who
reads the code reads the keys. This is one of the most common real-world cloud
credential leaks.
"""

DEBUG = False
REGION = "us-east-1"
INVOICE_BUCKET = "billingco-invoices"

# TODO(before launch): move these out of source! (nobody ever did)
AWS_ACCESS_KEY_ID = "AKIAZ7EXAMPLE9QWERTY1"
AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

# Third-party API token, also hard-coded:
STRIPE_API_KEY = "sk_live_EXAMPLE_not_a_real_key_000000000000"
