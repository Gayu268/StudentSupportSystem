"""Shared constants (allow-lists). Every value coming from a form is checked
against these allow-lists, never trusted directly (input validation)."""

ROLES = ("student", "staff", "admin")
CATEGORIES = ("Academic", "Financial", "Wellbeing", "Disability", "Accommodation", "Other")
STATUSES = ("New", "In Progress", "Awaiting Student", "Closed")
PRIORITIES = ("Low", "Normal", "Urgent")
# 'student' = visible to the student; 'internal' = staff-only (Internal Staff Notes)
VISIBILITIES = ("student", "internal")
