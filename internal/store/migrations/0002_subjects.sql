-- The identity record of each non-user subject (section 3.2). renews is
-- true for a machine and false for a service. stopped_ms is the stop time
-- (section 5.6); NULL when the subject is not stopped.
CREATE TABLE subjects (
  subject subject_name PRIMARY KEY CHECK (subject NOT LIKE 'user:%'),
  class text NOT NULL CHECK (class IN ('service', 'machine')),
  renews boolean NOT NULL,
  stopped_ms bigint,
  created_ms bigint NOT NULL,
  created_by text NOT NULL,
  CHECK (renews = (class = 'machine'))
);
