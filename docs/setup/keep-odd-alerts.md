# Keep alerts with odd values

Wazuh's indexer refuses an alert when one of its values is longer than 32,766 bytes, or has the wrong type, such as a word in a number field. The alert then stays in the manager's own file, and no search finds it or says that it is missing.

This script changes that. The alert is stored, and only the odd value cannot be searched. The alert still shows the value.

You need a running Wazuh from [the setup guide](wazuh.md).

## Run it

From the root of the repository:

```bash
uv run python deploy/wazuh/keep_odd_alerts.py
```

It asks for the password of `admin` (`WAZUH_INDEXER_PASSWORD` in `deploy/wazuh/.env`). What you type is not shown. Then it does three things:

- **For new indexes:** it adds the index template `wazuh-odd-alerts`. It also fixes the type of some fields that Wazuh does not name: `agent.labels.team`, `syscheck.changed_attributes`, and `arch`, `dpkg_status`, `euid`, `gid`, `pwd` and `tty` in `data`. Without this, the first alert of a day decides the type of a new field. The template of Wazuh itself stays as it is.
- **For alerts that are still refused:** Wazuh's ingest pipeline, which prepares each alert before it is stored, drops an alert that it cannot process, and nobody is told. The script takes only this drop out. The alert is still refused, but the manager now writes a line in its log. When somebody else has changed what the pipeline does after an error, the script leaves it as it is and says so.
- **For today:** it adds the same rules to the newest alert index, so nothing has to be restarted.

Alerts that were refused before stay refused.

A second run says "nothing to change".

The changes stay when the manager restarts or its container is made again. The manager writes its pipeline only when there is none with that name.

The script stops before any change when the pipeline is not there. Start the manager, wait until it runs, and run the script again. It also stops when somebody else has added an index template for the alerts. Two extra templates could give one field a type that does not work.

## When you update Wazuh

A new version can give a field another type. The extra template would then not fit, and the indexer could refuse to make the index for the next day. No alert would be stored until that is repaired. So:

1. Before the update, remove the extra template with the command under [Undo](#undo).
2. Update Wazuh, and wait until the manager runs.
3. Run the script again. It makes the rules from the new version, and takes the drop out of a new pipeline.

If you forgot step 1, do step 3 at once.

Also run the script again when the data of the indexer was deleted.

## See what was refused

After the script has run, the manager writes one line for each alert that the indexer refused. Before that, an alert that the pipeline dropped left no line. From `deploy/wazuh`:

```bash
docker compose logs wazuh.manager | grep "Cannot index event"
```

A line can hold the whole alert, with its command lines and log text, so give access to this log only to people who may read every alert.

The log keeps only the newest 30 MB, and goes when the container of the manager is made again, so an older refusal can be gone. No output does not prove that nothing is missing: only comparing the manager's alerts with the index does. The alert itself is in `/var/ossec/logs/alerts/alerts.json` in the manager.

## What is still refused

- An alert without a readable `timestamp`. It would be stored, but a search for a period would miss it without saying so.
- A group of values where one value is expected, or one value where a group is expected.
- A value other than true or false in a field for true or false.
- An alert that would bring its index over 10,000 different fields, or has more than 20 levels of groups.
- An alert with some unusual field names, or one that the pipeline cannot process for another reason.
- Two alerts that arrive together, when both are the first with a new field and the field has another type in each.

## What to know

- A value over 10,922 characters, or of the wrong type, is not found by a search for that value. A search by machine, rule or time does find the alert. Without the script, a value between 10,922 characters and 32,766 bytes could still be searched.
- A new system service is recognised by the path of its file. Over that length, a search for new services misses it, and a search for new files returns it. Linux allows no path over 4,096 bytes.
- Older indexes keep the old rules. On the first day, an alert that arrives late and belongs to the day before can still be refused.

## Undo

Run the commands from `deploy/wazuh`. Each `curl` asks for the password of `admin`.

**The rules.** New indexes then have only the rules of Wazuh. The newest index keeps the extra rules.

```bash
curl --disable --noproxy '*' --cacert local/certs/root-ca.pem --connect-to wazuh.indexer:9200:127.0.0.1:9200 \
  --user admin --request DELETE "https://wazuh.indexer:9200/_template/wazuh-odd-alerts"
```

**The pipeline.** The manager writes the one of Wazuh again when it starts and finds none. Stop it first, because alerts that arrive without a pipeline are refused.

```bash
docker compose stop wazuh.manager
curl --disable --noproxy '*' --cacert local/certs/root-ca.pem --connect-to wazuh.indexer:9200:127.0.0.1:9200 \
  --user admin --request DELETE "https://wazuh.indexer:9200/_ingest/pipeline/filebeat-*-wazuh-alerts-pipeline"
docker compose start wazuh.manager
```
