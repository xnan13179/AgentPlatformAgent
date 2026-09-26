import pytest
from honeyagent.configuration import read_settings, load_local_settings


def test_env_is_literal_and_existing_environment_has_priority(tmp_path):
    path = tmp_path / '.env'
    path.write_text('\ufeff# fixture\nSILICONFLOW_API_KEY="synthetic-$literal"\nSILICONFLOW_MODEL=fixture/model\nHONEYAGENT_ALLOWED_CIDRS=192.0.2.1/32\n', encoding='utf-8')
    env = {'HONEYAGENT_ENV_FILE': str(path), 'SILICONFLOW_MODEL': 'override/model'}
    load_local_settings(env)
    assert env['SILICONFLOW_API_KEY'] == 'synthetic-$literal'
    assert env['SILICONFLOW_MODEL'] == 'override/model'
    assert env['HONEYAGENT_ALLOWED_CIDRS'] == '192.0.2.1/32'
    assert read_settings(tmp_path / 'missing') == {}
    disabled = {'HONEYAGENT_ENV_FILE': ''}
    load_local_settings(disabled)
    assert disabled == {'HONEYAGENT_ENV_FILE': ''}


@pytest.mark.parametrize('content', [
    'SILICONFLOW_API_KEY="secret-unclosed',
    'SILICONFLOW_API_KEY=secret value',
    'SILICONFLOW_API_KEY=secret\nSILICONFLOW_API_KEY=secret-2',
    'UNSUPPORTED_SECRET=secret',
    'SILICONFLOW_API_KEY=' + 's' * 17000,
])
def test_invalid_config_never_echoes_values(tmp_path, content):
    path = tmp_path / '.env'
    path.write_text(content, encoding='utf-8')
    with pytest.raises(ValueError) as error:
        read_settings(path)
    assert 'secret' not in str(error.value)
