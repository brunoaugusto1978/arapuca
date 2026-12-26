# Contributing

In Portuguese or English. Small changes are easier to accept.

```bash
python3 -m unittest discover -s tests
python3 -m arapuca rehearse
python3 deploy/try_edge.py nginx /usr/sbin/nginx      # if you changed edge.py or quarantine.py
```

- **A new detector** says which kind of evidence it is and whether a page could cause it. Bring an example that fires and a similar innocent one that does not. If it changes a fate, add a character to `rehearse.py`.
- **A correction** brings a test that fails without it.
- **A pattern** over text from a visitor must be cheap on hostile input: add it to `test_hostile_urls_are_cheap`.
- **A new log format** is usually one entry in `DIALECTS`.
- **A string** in `signatures.json` needs a public source.
- Python 3.9 and its standard library only.
- The guides exist in two languages: change both.

Never paste real logs in an issue. The output of `measure` has only counts: share that.

We do not accept anything that strikes back or runs on a visitor's machine.
