CREATE INDEX syntax_lookup ON entities(
    json_extract(payload_json, '$.syntax.source_identity'),
    json_extract(payload_json, '$.syntax.category'),
    json_extract(payload_json, '$.syntax.written_name')
) WHERE kind='ast_node';
