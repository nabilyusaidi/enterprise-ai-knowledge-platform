# Let a person see only the alerts of their team

The platform searches Wazuh with the login of the person who asks, and Wazuh decides which alerts that person sees. This guide sets that up in the [Wazuh lab](wazuh.md): each machine gets a team, and a limited user may read the alerts of one team only. The reasons are in decision record [0009](../decisions/0009-ask-wazuh-directly.md).

Run every command from `deploy/wazuh`. Wazuh and the [lab machines](lab-machines.md) must be running.

## 1. Give the manager a team

The manager also raises alerts about itself. Its team is `wazuh`, set in `config/manager.conf`. An install that started before this setting was added needs one restart:

```bash
docker compose restart wazuh.manager
```

The machines connect again by themselves. No alerts are lost from the indexer.

## 2. Give each machine a team

Wazuh adds the label `team` to every alert of the machines in a group. In the lab, `web-01` goes to `team_a` and `db-01` to `team_b`.

1. Create the groups:

   ```bash
   docker compose exec wazuh.manager /var/ossec/bin/agent_groups -a -g team_a -q
   docker compose exec wazuh.manager /var/ossec/bin/agent_groups -a -g team_b -q
   ```

2. Write the label into the settings of each group, and check them. This replaces the settings of the group, so only do it for a new one:

   ```bash
   for team in team_a team_b; do
     echo "<agent_config><labels><label key=\"team\">$team</label></labels></agent_config>" \
       | docker compose exec -T wazuh.manager tee "/var/ossec/etc/shared/$team/agent.conf"
     docker compose exec wazuh.manager /var/ossec/bin/verify-agent-conf \
       -f "/var/ossec/etc/shared/$team/agent.conf"
   done
   ```

   Each check must say `OK`.

3. Look up the ids of the machines:

   ```bash
   docker compose exec wazuh.manager /var/ossec/bin/agent_control -l
   ```

4. Add each machine to its group. Replace `001` and `002` with the ids of `web-01` and `db-01`:

   ```bash
   docker compose exec wazuh.manager /var/ossec/bin/agent_groups -a -i 001 -g team_a -q
   docker compose exec wazuh.manager /var/ossec/bin/agent_groups -a -i 002 -g team_b -q
   ```

New alerts have the label after about a minute. The agent on each machine restarts by itself. What happens on the machine during that restart can be missed: in the lab, failed logins at that moment gave no alert.

To move a machine to another team later, add it to the new group and take it out of the old one:

```bash
docker compose exec wazuh.manager /var/ossec/bin/agent_groups -a -i 001 -g team_b -q
docker compose exec wazuh.manager /var/ossec/bin/agent_groups -r -i 001 -g team_a -q
```

## 3. Add a limited user

```bash
./add-limited-user.sh
```

The script asks for the team, a name for the user, the password of `admin` (`WAZUH_INDEXER_PASSWORD` in `.env`) and a new password of at least 12 characters. The passwords are not shown while you type.

The first time, it also asks to take a right away from all users. Wazuh lets every user write to an index with their own name. With a second name for that index, a limited user could add false alerts for any team, or stop every search. Answer `yes`, unless somebody uses such an index on purpose. The administrator and the dashboard have their own rights and do not need this one. Without a `yes`, nothing is changed.

Somebody may have used that right before. The script stops when an index that Wazuh did not make counts as an alert index, and names it. Look at it first: an older version of Wazuh, or a restored backup, can leave real alerts under another name. Delete it only when it holds no real alerts, and run the script again.

Loading the security settings of the indexer again, or installing it again, gives the right back. Run the script again after that.

At the end it signs in as the new user and says how many alerts that user can read.

Run it again to give the same user a new password. It does not change a user that it did not make, or a role that somebody changed by hand.

The user has one role, `alerts_<team>`, which only reads the indexes `wazuh-alerts-*`. The script checks that there is no other.

## 4. Check it

1. Create an alert on each machine, from the root of the repository:

   ```bash
   uv run python deploy/wazuh/lab/run_situation.py changed-file
   uv run python deploy/wazuh/lab/run_situation.py failed-logins
   ```

2. Count the alerts of each machine as the limited user, from `deploy/wazuh`. Replace `anna` with the name you chose. The command asks for that user's password:

   ```bash
   curl --disable --noproxy '*' --cacert local/certs/root-ca.pem --connect-to wazuh.indexer:9200:127.0.0.1:9200 \
     --user anna --header "Content-Type: application/json" \
     --data '{"size":0,"aggs":{"machines":{"terms":{"field":"agent.name"}}}}' \
     "https://wazuh.indexer:9200/wazuh-alerts-*/_search?pretty"
   ```

   A user of `team_a` must see `web-01` and no other machine. With `--user admin` the same command shows every machine.

## What to know

- **An alert that the indexer refused is in no search.** Follow [this guide](keep-odd-alerts.md) once. The indexer then stores alerts with very long values, and most alerts with a value of the wrong type.
- **Old alerts stay hidden.** An alert keeps the label it had when it was made. Alerts from before step 2 have none, so limited users never see them.
- **A new machine has no label at first.** Its alerts of about the first minute stay hidden. A machine that moves to another group keeps its old label for about as long.
- **The administrator of a machine can fake its label.** That can show the machine's alerts to another team, or hide them from everyone. It does not show that person the alerts of other machines. The project owner accepted this risk for the lab on 2027-01-01.
- **A limited user can still learn a little about other teams.** The platform sends only fixed searches, but the user can also ask Wazuh directly with their own login. In a test, a spelling suggestion then gave the name of another team's machine, and a word count said whether a guessed name exists. It gave no alerts.
- **One closed index stops every search.** Without this rule, a count would be too low and nothing would say so. Open or delete the index to search again.
- **Keep `do_not_fail_on_forbidden` off** in the security settings of the indexer. It is off in this lab. It can leave out indexes that a person may not read, without an error.
- **Logins from a company directory are not tested.** A password that changes there may keep working for a while. For users made with the script, a changed password or a deleted user counts from the next request.

## Undo

Each command asks for the password of `admin`. Delete the user:

```bash
curl --disable --noproxy '*' --cacert local/certs/root-ca.pem --connect-to wazuh.indexer:9200:127.0.0.1:9200 \
  --user admin --request DELETE \
  "https://wazuh.indexer:9200/_plugins/_security/api/internalusers/anna"
```

Delete the role only when the team has no other limited user, because they all use it:

```bash
curl --disable --noproxy '*' --cacert local/certs/root-ca.pem --connect-to wazuh.indexer:9200:127.0.0.1:9200 \
  --user admin --request DELETE \
  "https://wazuh.indexer:9200/_plugins/_security/api/roles/alerts_team_a"
```

Give all users their own index back only when there is no limited user left:

```bash
curl --disable --noproxy '*' --cacert local/certs/root-ca.pem --connect-to wazuh.indexer:9200:127.0.0.1:9200 \
  --user admin --request PUT --header "Content-Type: application/json" --data '{"users":["*"]}' \
  "https://wazuh.indexer:9200/_plugins/_security/api/rolesmapping/own_index"
```

Take the machines out of the groups, with their own ids, and delete the groups:

```bash
docker compose exec wazuh.manager /var/ossec/bin/agent_groups -r -i 001 -g team_a -q
docker compose exec wazuh.manager /var/ossec/bin/agent_groups -r -i 002 -g team_b -q
docker compose exec wazuh.manager /var/ossec/bin/agent_groups -r -g team_a -q
docker compose exec wazuh.manager /var/ossec/bin/agent_groups -r -g team_b -q
```

New alerts are without a label after about a minute. Alerts that already have one keep it.
