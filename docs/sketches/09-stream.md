# 9. A stream from open to end

`log print follow` and a monitor without `once` run until stopped. The crate offers them as a
stream, not a reply: records handed over as they come, until a bound the crate keeps ends it
(COMMANDS §6). A stream belongs to the group of what it reads — following the log is status —
but never ends, so it is an operation of its own that no named filter takes (COMMANDS §1).
`follow` on `/log`, the log as it is written, is the first stream.

![A stream from open to end](09-stream.png)

## Records as they come

- **A stream is an operation of its own**, of the class that reads only, at read-only. A filter
  allows it by name, like any other operation; no named filter includes it; the open policy,
  which is not a filter, allows it (COMMANDS §6, FILTER §8, §10).
- **The wrong call is refused before anything is sent.** A stream is read only through the stream
  call, and every other operation only through the request call (COMMANDS §6).
- **One stream at a time, on its own channel.** While a stream is open, it holds the session: no
  request can be made meanwhile, and nothing else is sent (COMMANDS §6).
- **Each record is read as soon as it is whole** — when the next record has begun, or the command
  has ended — so the newest record of a quiet log waits for the next one (COMMANDS §6).
- **Read, selected and redacted like a reply's record.** Each record goes through the strict
  parser, is selected and redacted under the policy as a reply's record would be, and is handed
  over; nothing unparsed is ever handed over. A record the parser cannot read ends the stream with
  an error, and the crate closes the channel, so the device stops (COMMANDS §6).
- **How the records are handed over** — an iterator, a channel, a callback — is the developer's
  choice; the consumer can stop at any record (COMMANDS §6).

## How it ends

- **Every stream is bounded by the crate.** It ends at the first of: a duration the consumer
  chooses within the crate's range, a number of records, the bound on output (SPEC §6.8), the
  session's time limit, or the consumer closing it (COMMANDS §6). The bounds are safe defaults the
  consumer can override within their range; a value outside it is refused when it is made, never
  clamped (COMMANDS §2, SPEC §2.4):

  | Bound | Range | Default |
  |---|---|---|
  | A stream's duration | 1 to 3600 seconds | 60 seconds |
  | A stream's number of records | 1 to 10000 | 1000 |

- **The crate closes the channel when it ends**, so the device stops, and when an error ends it;
  stopping closes the device's side. The end says which bound ended it (COMMANDS §6).
- **The next command meets no stream.** The stream's channel is closed before the next command's
  is opened, as a cancelled read's is (COMMANDS §6, SPEC §5.7).
- That closing the channel stops it on the device is established on v6 and v7 for every stream
  before it is offered (COMMANDS §9).
