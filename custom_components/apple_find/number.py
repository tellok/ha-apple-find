"""Configure the fallback polling cadence independently for each target."""

from homeassistant.components.number import NumberEntity, NumberMode
from homeassistant.const import EntityCategory, UnitOfTime

from .controls import TargetControl, discover_controls
from .polling import CONF_INTERVALS, MAX_INTERVAL, MIN_INTERVAL, configured_interval, poll_interval


async def async_setup_entry(hass, entry, async_add_entities):
    discover_controls(entry, async_add_entities, lambda *args: PollInterval(entry, *args))


class PollInterval(TargetControl, NumberEntity):
    _attr_translation_key = "poll_interval"
    _attr_entity_category = EntityCategory.CONFIG
    _attr_native_min_value = MIN_INTERVAL
    _attr_native_max_value = MAX_INTERVAL
    _attr_native_step = 1
    _attr_native_unit_of_measurement = UnitOfTime.SECONDS
    _attr_mode = NumberMode.BOX

    @property
    def native_value(self):
        return configured_interval(self.entry, target) if (target := self.resolved_target) else None

    async def async_added_to_hass(self):
        await super().async_added_to_hass()
        # The Me control and the matching device edit the same entry option.
        self.async_on_remove(self.entry.add_update_listener(self._options_changed))

    async def _options_changed(self, hass, entry):
        self.async_write_ha_state()

    async def async_set_native_value(self, value):
        intervals = {**self.entry.options.get(CONF_INTERVALS, {}), self.require_target(): poll_interval(value)}
        self.hass.config_entries.async_update_entry(self.entry, options={**self.entry.options, CONF_INTERVALS: intervals})
        self.async_write_ha_state()
