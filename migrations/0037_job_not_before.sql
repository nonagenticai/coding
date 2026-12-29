-- When a requeued job may be claimed again.
--
-- A retryable failure used to put the job back in the queue for an immediate claim, so a short
-- outage of GitHub or the cluster spent every attempt within seconds. NULL means "now": a new
-- job, or one whose lease lapsed.
ALTER TABLE jobs ADD COLUMN not_before timestamptz;
