"""Bounded pre-equipment projection for recovered25 local rebirth.

Reuse the shared descendant-supported base-stat model and recovered25 runtime
EXP threshold table; the native creation call itself remains independently
verified with controlled external callbacks. This is not the native full
compliance/EXP setter execution, equipment calculation or AI recomputation.
No automatic migration of missing rebirth identity and no original RNG claim.
"""
from tools.pet_recovered25_rebirth_shared_session import apply_rebirth
from tools.stoneage_local_runtime_core import LocalRuntimeSessionState
from tools.stoneage_player_growth_model import base_derived_stats
from tools.stoneage_recovered25_enemybase_runtime import Recovered25EnemybaseRuntime
from tools.stoneage_recovered25_exp_runtime import Recovered25ExpRuntime
from tools.stoneage_singleplayer_domain import PetSlot


def apply_rebirth_with_base_projection(
    session, *, owner, enemybase_runtime, exp_runtime, offsets, destinations,
    pre_equipment_only, reject_delete_slot=None, reject_creation_index=False,
):
    """Use loaded source-scoped tables and one shared stat projection.

    Explicit opt-in is required because the actual native compliance function
    has additional equipment, AI and state effects. The returned attack,
    defense, quick and HP are the base/pre-equipment reference values only.
    The caller must not present this as complete native compliance.
    """
    if not isinstance(session, LocalRuntimeSessionState) or session.world_profile != "recovered25":
        raise ValueError("recovered25 session required")
    if pre_equipment_only is not True:
        raise ValueError("only pre-equipment base projection supported")
    if not isinstance(enemybase_runtime, Recovered25EnemybaseRuntime):
        raise ValueError("recovered25 enemybase runtime required")
    if not isinstance(exp_runtime, Recovered25ExpRuntime):
        raise ValueError("recovered25 EXP runtime required")

    target = session.player_state.pets.get(PetSlot(0))
    if target is None:
        return session, 0, []
    template_id = target.template_id.value
    template = enemybase_runtime.templates.get(template_id)
    if template is None or template.tempno != template_id:
        raise ValueError("missing exact recovered25 target template")
    initnum = template.init_num
    if type(initnum) is not int or initnum <= 0:
        raise ValueError("missing positive recovered25 INITNUM")
    threshold = exp_runtime.threshold(1)

    def project(internal):
        stats = base_derived_stats(*internal)
        return {"max_hp": stats["max_hp"], "attack": stats["attack_power"],
                "defense": stats["defence_power"], "quick": stats["quick"],
                "exp": 0, "max_exp": threshold}

    return apply_rebirth(
        session, owner=owner, template_pet_id=template_id, initnum=initnum,
        projection=project, offsets=offsets, destinations=destinations,
        reject_delete_slot=reject_delete_slot,
        reject_creation_index=reject_creation_index)
