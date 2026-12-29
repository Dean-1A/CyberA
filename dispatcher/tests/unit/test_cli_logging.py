from unittest.mock import Mock

from agent_dispatcher import cli


def test_cli_enables_only_the_dedicated_model_diagnostic_logger(monkeypatch):
    monkeypatch.setattr('sys.argv', ['agent-dispatcher', '--config', '/unused.yaml'])
    database = Mock()
    monkeypatch.setattr(cli, 'Database', Mock(return_value=database))
    config = Mock(database_url='sqlite:///:memory:')
    monkeypatch.setattr(cli.DispatcherConfig, 'load', Mock(return_value=config))
    for name in ('create_runtime', 'RunService', 'DispatcherDaemon', 'create_app'):
        monkeypatch.setattr(cli, name, Mock())
    serve = Mock()
    monkeypatch.setattr(cli.uvicorn, 'run', serve)
    cli.main()
    logging_config = serve.call_args.kwargs['log_config']
    assert logging_config['loggers']['agent_dispatcher.model_requests'] == {
        'handlers': ['default'], 'level': 'INFO', 'propagate': False,
    }
    assert 'agent_dispatcher.model_requests' not in cli.uvicorn.config.LOGGING_CONFIG['loggers']
    database.close.assert_called_once()
