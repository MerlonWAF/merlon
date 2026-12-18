# Test corpora

Request fixtures for end-to-end tests, golden serialiser tests and the adversarial suite. Corpora land from milestone M1.

Rules:

- Synthetic data, or data from public datasets whose terms allow redistribution. Never real user traffic or customer data.
- If a dataset can't be redistributed, commit a download script instead of the data.
- Secrets in fixtures (passwords, tokens, card numbers) must be obviously fake, e.g. test card numbers from payment providers' documentation.
