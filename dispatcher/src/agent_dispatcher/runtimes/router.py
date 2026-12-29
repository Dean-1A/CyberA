"""Resolve persisted environments to the Docker runtime with an ownership check."""

from sqlalchemy import select

from agent_dispatcher.persistence import environments


class RuntimeRouter:
    def __init__(self, database, backend, *, namespace="default"):
        self.database = database
        self.backend = backend
        self.namespace = namespace

    def close(self):
        self.backend.close()

    def ensure(self, client_id, spec, **options):
        return self.backend.ensure(client_id, spec, **options)

    def reuse(self, client_id, spec, environment_id, external_id):
        return self.backend.reuse(client_id, spec, environment_id, external_id)

    def _backend(self, environment_id, client_id=None, external_id=None):
        with self.database.connection() as conn:
            row = (
                conn.execute(
                    select(
                        environments.c.client_id,
                        environments.c.external_id,
                    ).where(
                        environments.c.namespace == self.namespace,
                        environments.c.id == environment_id,
                    )
                )
                .mappings()
                .one_or_none()
            )
        if row is None or (client_id is not None and row["client_id"] != client_id):
            raise LookupError("execution environment does not exist")
        if external_id is not None and row["external_id"] != external_id:
            raise LookupError("execution environment handle is stale")
        return self.backend

    def get(self, environment_id, client_id=None):
        return self._backend(environment_id, client_id).get(environment_id, client_id)

    def handle(self, environment_id, client_id=None):
        return self._backend(environment_id, client_id).handle(
            environment_id, client_id
        )

    def write_text(self, environment, path, content):
        return self._backend(
            environment.id, external_id=environment.external_id
        ).write_text(environment, path, content)

    def read_text(self, environment, path):
        return self._backend(
            environment.id, external_id=environment.external_id
        ).read_text(environment, path)

    def read_resume_session(self, environment, path):
        return self._backend(
            environment.id, external_id=environment.external_id
        ).read_resume_session(environment, path)

    def read_work_artifact(self, environment, run_id, attempt, path):
        return self._backend(
            environment.id, external_id=environment.external_id
        ).read_work_artifact(environment, run_id, attempt, path)

    def start_process(self, environment, **kwargs):
        return self._backend(
            environment.id, external_id=environment.external_id
        ).start_process(environment, **kwargs)

    def browser_request(self, environment, command):
        return self._backend(
            environment.id, external_id=environment.external_id
        ).browser_request(environment, command)

    def process_backend_identity(self, environment):
        return self._backend(
            environment.id, external_id=environment.external_id
        ).process_backend_identity(environment)

    def confirm_environment_destroyed(self, ref):
        # Resolve namespace ownership, but not the current external_id: a new
        # incarnation may already have replaced the exact old container in ref.
        return self._backend(ref["environment_id"]).confirm_environment_destroyed(ref)

    def confirm_environment_stopped(self, ref):
        return self._backend(ref["environment_id"]).confirm_environment_stopped(ref)

    def stop(self, environment):
        return self._backend(environment.id, external_id=environment.external_id).stop(
            environment
        )

    def destroy(self, environment):
        return self._backend(
            environment.id, external_id=environment.external_id
        ).destroy(environment)
