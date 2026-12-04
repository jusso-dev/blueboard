-- Schedules now run in their time zone (an IANA id such as Australia/Sydney). Until now the column was a free-text
-- label and every cron ran in UTC, so existing schedules keep exactly the times they had by becoming UTC.
update schedules set timezone = 'UTC' where timezone <> 'UTC';
