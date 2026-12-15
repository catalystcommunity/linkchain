-- The owner slug of a subject (section 6.5). Each subject has at most one
-- slug, and each slug belongs to one subject.
CREATE TABLE owners (
  slug owner_slug NOT NULL UNIQUE,
  subject subject_name PRIMARY KEY
);
