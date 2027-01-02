# 0010: Keep the sessions of signed-in people in the memory of the server

- **Status:** Accepted
- **Date:** 2027-01-01

## Context

Every search runs with the Wazuh login of the person who asked ([0009](0009-ask-wazuh-directly.md)), so the platform needs that login again at each request. It opens everything the person may see in Wazuh. This record says where it is kept between two requests, for how long, and what happens after a restart.

Wazuh's own temporary token is no replacement. In a trial on 2027-01-01 it kept working after the user was deleted.

## Options considered

- **Memory of the server:** the platform never writes the login down, and a restart removes it. People must sign in again after each restart, and a second API process would not know the sessions of the first.
- **Our database, encrypted:** sessions survive a restart and can be shared. The logins then also reach the backups, and the key must be kept somewhere safe.
- **The browser, in an encrypted cookie:** nothing to keep on the server. The password goes back to the browser, and a copied cookie cannot be cancelled when the person signs out.

## Decision

The project owner decided on 2027-01-01:

- A login is kept only in the memory of the API process.
- A session ends after 30 minutes without use, and after 8 hours in total.
- A restart signs everyone out.

Chosen during the build:

- **Session ids** are 32 random bytes. Ids and passwords show as asterisks in logs and errors.
- **A limit on the number of sessions:** 100 at once by default, and never more than 1,000. When all places are taken, a new sign-in is refused and nobody is signed out.
- **Settings can only make the two times shorter.** Longer times need a new record.

## Why

- A copy of the database or of a backup holds no login.
- There is no encryption key to keep, replace or lose.
- After a restart, people only have to sign in again. A leaked login opens all the alerts that person may see.

## Consequences

**Easier**

- Ending a session is enough to forget the login. There is no stored copy to delete.

**Harder**

- The API must run as one process. With two, a person would be signed in to only one of them.
- Each update of the API signs everyone out.
- Python cannot overwrite a text in memory. Someone who can read the memory of the server can read the logins in use, and possibly those of ended sessions.
- An ended session is removed when the store is next used. The app must also call `remove_ended()` on a timer, or a login stays in memory while nobody uses the API.
- One person who signs in many times can take all the places. A limit for each person belongs with the sign-in route, because the store does not know names.
- The store needs Linux, because its clock also counts the time that the machine sleeps.

**Added on 2027-01-02**

- The sign-in exists. The project owner decided that a person has at most 3 sessions, and that a fourth sign-in ends the oldest one. The store itself counts them by the name of the login, so the sentence above about the sign-in route no longer applies.
- The app calls `remove_ended()` every 60 seconds.
- The counts of wrong passwords are kept in the same memory. They need one process too, and a restart clears them.

**What would make us change this**

- One API process is no longer enough.
- People sign in through a company directory, so the platform no longer needs their password.
