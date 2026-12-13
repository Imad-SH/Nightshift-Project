"""
Agent 2's SIEM investigation: searches the SIEM's stored events around an alert, the way an analyst
would, and reports what it found with the evidence behind it.

- entities.py: the people, machines, addresses and files in the alert
- catalog.py: the questions Agent 2 can ask, each a fixed read-only search, and how to read the answer
- questions.py: the questions the AI writes for this alert, turned into checked searches (grounded values,
  bounded windows); in follow-up rounds it can also pick standard checks of the catalog
- planner.py: the model chain (Agent-02, then Agent-01, then Agent-03) and the summary
- investigator.py: runs the rounds within the search and time budget, and writes the report
"""
