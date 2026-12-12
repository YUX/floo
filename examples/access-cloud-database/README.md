# Access a cloud database

Use Floo to reach a PostgreSQL instance that accepts connections only on
the relay's loopback interface. This example keeps the database port off the
public network.

1. Follow the [shared setup](../) to generate matching credentials and set
   the relay hostname.
2. On the database host, start `./floos floos.toml`. It routes `postgres` to
   `127.0.0.1:5432`.
3. On your workstation, start `./flooc flooc.toml`. If local port 5432 is
   occupied, use `./flooc -l 15432 flooc.toml` and change the port in the
   command below to 15432.

Connect from the workstation with the database's own credentials.

```sh
psql -h 127.0.0.1 -p 5432 -U dbuser dbname
```

Add another name in `[services]` on both peers to reach another database.
Forward services can each have a [separate token](../../configs/).
