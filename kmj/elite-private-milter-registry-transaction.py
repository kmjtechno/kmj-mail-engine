#!/usr/bin/python3
"""Private-only Milter registry transaction and exact rollback.

The owner installer must supply an authenticated, identity-checked recovery
connection and a durable root-only snapshot writer. No entrypoint opens
public ports, stops a service or renews any signed authority.
"""
import copy
import re

class Refused(ValueError):pass
def need(ok,code):
    if not ok:raise Refused(code)
def oid(x):
    need(type(x) is str and re.fullmatch("[A-Za-z0-9_-]{1,255}",x),"MILTER_REGISTRY_ID")
    return x
def rows(result,count=None):
    need(type(result) is dict and not any(result.get(k) for k in
         ("notCreated","notUpdated","notDestroyed","notFound")),"MILTER_REGISTRY_REJECTED")
    values=result.get("list")
    need(type(values) is list and len(values)<=64 and all(type(x) is dict for x in values)
         and (count is None or len(values)==count),"MILTER_REGISTRY_READBACK_COUNT")
    return values
def spec():
    return {"host":"127.0.0.1","port":7357,"stages":{"data":True},
        "enable":{"else":"true"},"tempFailOnError":True,"protocolVersion":"v6",
        "useTls":False,"allowInvalidCerts":False,"connectTimeout":5000,
        "commandTimeout":15000,"dataTimeout":60000,"maxResponseSize":65536}
def size_patch():return {"maxMessageSize":{"else":str(20*1024*1024)}}
def target_size_matches(observed):
    # Actual native GET adds an empty match map to the signed 20 MiB expression.
    # Never normalize a conditional expression or a different value/type.
    target=size_patch()["maxMessageSize"]
    return type(observed) is dict and observed in (target,dict(target,match={}))
SINGLETON_ID="singleton"
def effective_stage(call):
    # Native GET without ids enumerates persisted rows only. A missing row
    # must be resolved by an explicit canonical ID on the same verified peer.
    props=["id","maxMessageSize"]
    persisted=rows(call("MtaStageData","get",{"properties":props}))
    need(len(persisted)<=1 and all(x.get("id")==SINGLETON_ID for x in persisted),
         "MILTER_REGISTRY_STAGE_SINGLETON_DRIFT")
    if persisted:
        return persisted[0]
    effective=rows(call("MtaStageData","get",{"ids":[SINGLETON_ID],"properties":props}),1)[0]
    need(effective.get("id")==SINGLETON_ID,"MILTER_REGISTRY_STAGE_SINGLETON_DRIFT")
    return effective
def snapshot(call):
    # Require no other Milter configuration: never remove third-party filters.
    need(rows(call("MtaMilter","get",{"properties":["id",*spec()]}))==[],
         "MILTER_REGISTRY_EXISTING")
    stage=effective_stage(call)
    need(set(stage)=={"id","maxMessageSize"} and type(stage["maxMessageSize"]) is dict,
         "MILTER_REGISTRY_ORIGINAL_SIZE")
    return {"schema":"KMJ_PRIVATE_MILTER_REGISTRY_ROLLBACK_V1",
            "stage_id":oid(stage["id"]),"old_size":copy.deepcopy(stage["maxMessageSize"]),
            "milters":[],"public_cutover":False}
def read_stage(call,record):
    stage=rows(call("MtaStageData","get",{"ids":[record["stage_id"]],
                                         "properties":["id","maxMessageSize"]}),1)[0]
    need(stage.get("id")==record["stage_id"] and set(stage)=={"id","maxMessageSize"},
         "MILTER_REGISTRY_STAGE_ID")
    return stage["maxMessageSize"]
def all_filters(call):
    return rows(call("MtaMilter","get",{"properties":["id",*spec()]}))
def exact_filter(row):
    need(type(row) is dict and set(row)=={"id",*spec()},"MILTER_REGISTRY_FIELDS")
    oid(row["id"])
    # Actual Elite native JMAP GET canonicalizes an unconditional expression
    # by adding an empty match object. Only this exact extra field is allowed.
    # Keep the signed create contract unchanged and reject any nonempty match,
    # extra field, changed type, or changed value.
    for k,v in spec().items():
        observed=row[k]
        if k=="enable" and type(observed) is dict and observed=={"match":{},"else":"true"}:
            observed={"else":"true"}
        need(type(observed) is type(v) and observed==v,"MILTER_REGISTRY_FILTER_DRIFT")
    return row["id"]
def valid_record(record):
    need(type(record) is dict and set(record)=={"schema","stage_id","old_size","milters","public_cutover"}
         and record["schema"]=="KMJ_PRIVATE_MILTER_REGISTRY_ROLLBACK_V1" and
         record["milters"]==[] and record["public_cutover"] is False and
         type(record["old_size"]) is dict,"MILTER_REGISTRY_SNAPSHOT")
    oid(record["stage_id"])
def no_errors(r,phase="GENERAL"):
    need(type(r) is dict,"MILTER_REGISTRY_REJECTED")
    if not any(r.get(k) for k in
            ("notCreated","notUpdated","notDestroyed","notFound")):
        return
    # Never emit arbitrary API error descriptions, values or credential data.
    # Surface ONLY a source-owned type and field name after exact rollback.
    errors=r.get("notCreated")
    if phase=="CREATE" and type(errors) is dict and \
            set(errors)=={"kmj-native-scanner"}:
        item=errors["kmj-native-scanner"]
        if type(item) is dict:
            kinds={"invalidProperties":"INVALID_PROPERTIES",
                   "invalidArguments":"INVALID_ARGUMENTS",
                   "forbidden":"FORBIDDEN",
                   "serverFail":"SERVER_FAIL",
                   "notFound":"NOT_FOUND","overQuota":"OVER_QUOTA"}
            raw_type=item.get("type")
            kind=kinds.get(raw_type) if type(raw_type) is str else None
            if kind:
                props=item.get("properties")
                fields=sorted({v for v in props if type(v) is str and v in spec()}) \
                    if type(props) is list and len(props)<=32 else []
                suffix="_"+fields[0].upper() if len(fields)==1 else ""
                raise Refused("MILTER_REGISTRY_REJECTED_CREATE_"+kind+suffix)
    raise Refused("MILTER_REGISTRY_REJECTED")
def rollback(call,record,owned_id):
    """Only undo an exactly identified filter created by this invocation."""
    valid_record(record)
    current=all_filters(call)
    if current:
        need(len(current)==1 and owned_id is not None and exact_filter(current[0])==owned_id,
             "MILTER_REGISTRY_ROLLBACK_OWNERSHIP")
        reply=call("MtaMilter","set",{"destroy":[owned_id]})
        no_errors(reply)
        need(reply.get("destroyed")==[owned_id],"MILTER_REGISTRY_DESTROY_ACK")
    current_size=read_stage(call,record)
    if current_size!=record["old_size"]:
        need(target_size_matches(current_size),"MILTER_REGISTRY_ROLLBACK_SIZE_DRIFT")
        reply=call("MtaStageData","set",{"update":{record["stage_id"]:
                   {"maxMessageSize":record["old_size"]}}})
        no_errors(reply)
        need(type(reply.get("updated")) is dict and record["stage_id"] in reply["updated"],
             "MILTER_REGISTRY_ROLLBACK_ACK")
    need(all_filters(call)==[] and read_stage(call,record)==record["old_size"],
         "MILTER_REGISTRY_ROLLBACK_READBACK")
    return {"registry_rollback_verified":True,"public_cutover":False}
def activate(call,write_snapshot,write_owned_id):
    # write_snapshot and write_owned_id must durably preserve exact rollback
    # evidence before changing the next object. An uncertain create response
    # cannot be mistaken for ownership; leave a recovery-required checkpoint.
    record=snapshot(call)
    valid_record(record)
    write_snapshot(copy.deepcopy(record))
    owned_id=None
    try:
        reply=call("MtaMilter","set",{"create":{"kmj-native-scanner":spec()}})
        no_errors(reply,"CREATE")
        created=reply.get("created")
        need(type(created) is dict and set(created)=={"kmj-native-scanner"} and
             type(created["kmj-native-scanner"]) is dict,"MILTER_REGISTRY_CREATE_ACK")
        owned_id=oid(created["kmj-native-scanner"].get("id"))
        write_owned_id(owned_id)
        current=all_filters(call)
        need(len(current)==1 and exact_filter(current[0])==owned_id,
             "MILTER_REGISTRY_CREATE_READBACK")
        need(read_stage(call,record)==record["old_size"],"MILTER_REGISTRY_STAGE_DRIFT")
        reply=call("MtaStageData","set",{"update":{record["stage_id"]:size_patch()}})
        no_errors(reply)
        need(type(reply.get("updated")) is dict and record["stage_id"] in reply["updated"],
             "MILTER_REGISTRY_UPDATE_ACK")
        current=all_filters(call)
        need(len(current)==1 and exact_filter(current[0])==owned_id and
             target_size_matches(read_stage(call,record)),"MILTER_REGISTRY_FINAL_READBACK")
        return {"registry_readback_verified":True,"milter_id":owned_id,
                "native_smtp_data_verified":False,"public_cutover":False}
    except BaseException as original:
        try:rollback(call,record,owned_id)
        except BaseException:raise Refused("MILTER_REGISTRY_ROLLBACK_REVIEW_REQUIRED") from None
        # Only source-owned machine-readable codes survive a verified rollback.
        code=str(original) if type(original) is Refused else ""
        if re.fullmatch("MILTER_REGISTRY_[A-Z0-9_]{1,85}",code):
            raise Refused("MILTER_REGISTRY_ACTIVATION_ROLLED_BACK__"+
                          code.removeprefix("MILTER_REGISTRY_")) from None
        raise Refused("MILTER_REGISTRY_ACTIVATION_ROLLED_BACK_UNKNOWN") from None
