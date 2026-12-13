"""
Ask Nightshift: an analyst's question in plain words, answered from read-only searches.

- plan.py: the model turns the question into at most three searches, in a fixed structure that is checked
  (kinds of things, filters, time range, limits); it never writes a query
- alerts.py: searches in the alerts Nightshift received and analysed (verdicts, cases)
- service.py: runs the searches (the SIEM through its connector, as Agent 2 does), writes the answer, keeps
  the question in the analyst's history
"""
