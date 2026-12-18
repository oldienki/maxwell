# Architecture Proposal: Несимметричная иерархия HTB в `qos-pool`
<!-- Link base: write relative links with the repository root as the base. -->

> **Note:** This proposal follows the workflow defined in [ARCHITECT.md](agentic/ARCHITECT.md).

- **Author:** Antigravity (agent session)
- **Created:** 2026-12-17
- **Status:** implemented
- **Implemented:** 2026-12-17

## 1. Summary

Этот proposal расширяет крейт `qos-pool` ([crates/qos-pool](crates/qos-pool/src/lib.rs)) поддержкой несимметричных иерархий Linux HTB глубиной от 1 до 3+ уровней. Каждый поток по-прежнему получает один `QosToken` и один листовой `ClassId` для `ct mark`, но на LAN-интерфейсе (Download) и WAN-интерфейсах (Upload) этот класс может находиться на разной глубине и под разными `Inner`-родителями. Изменение добавляет типобезопасное API `allocate_hierarchical`, сохраняет существующий плоский `allocate`, устраняет коллизии правил с одинаковой скоростью через `ScopeId` и защищает `sch_htb` от `EBUSY`, `reparent drift` и пробития родительского потолка.

## 2. Motivation

Домашний L7-файрвол Maxwell ([FIREWALL_DESIGN_RU.md](docs/FIREWALL_DESIGN_RU.md)) разделяет лимиты скорости на две области действия: «на каждое устройство» (`Device`) и «общий на всю сеть» (`Lan`). Текущий плоский `qos-pool` ([QOS_POOL_ARCHITECTURE.md](docs/QOS_POOL_ARCHITECTURE.md)) создаёт все классы прямо под корнем `htb 1:`, что порождает три проблемы:

1. **Пробитие общего потолка сети:** при правилах `Streaming → 30 Mbps (Lan)` и `#школьник, Streaming → 15 Mbps (Device)` трое детей получают три независимых листа по `15 Mbps` (суммарно `45 Mbps` вместо `30 Mbps`).
2. **Суммирование лимитов внутри устройства:** при правилах `Host A, Any → 20 Mbps` и `Host A, Streaming → 5 Mbps` устройство получает два отдельных листа (`20 + 5 = 25 Mbps` вместо `20 Mbps`).
3. **Коллизия разных правил с одинаковой скоростью:** `BucketKey { qos, wans, client }` в [allocator.rs](crates/qos-pool/src/allocator.rs#L29-L33) не хранит идентификатор правила, поэтому два разных `Lan`-правила по `20 Mbps` (`Streaming` и `Games`) делят один общий HTB-класс.

Нижний слой `nlink-tc` ([socket.rs](crates/nlink-tc/src/socket.rs#L401-L578), [htb.rs](crates/nlink-tc/src/htb.rs#L66-L79)) уже реализует `HtbClassSpec::parent_class_id`, `TcSocket::upsert_htb_parent_class` и `TcSocket::dump_htb_classes_with_parent`. Не хватает только иерархического управления жизненным циклом в `qos-pool`.

## 3. Current Architecture

Актуальная архитектура `qos-pool` описана в [QOS_POOL_ARCHITECTURE.md](docs/QOS_POOL_ARCHITECTURE.md) ([ARCHITECTURE.md](docs/ARCHITECTURE.md) датирован `2026-12-06` и не включает `qos-pool`):

- **Данные и ключи ([types.rs](crates/qos-pool/src/types.rs), [allocator.rs](crates/qos-pool/src/allocator.rs)):** `ClassAllocator<K>` хранит плоский массив `slots: Vec<Option<SlotEntry<K>>>` в диапазоне `min_class..=max_class`, FIFO `free_list` и карту `buckets: HashMap<BucketKey<K>, ClassId>`, где `BucketKey { qos, wans, client }`.
- **Интерфейсы ([iface.rs](crates/qos-pool/src/iface.rs)):** `InterfaceTable` вычисляет цели через `target_ifaces_for_bucket` и `desired_spec_for_ifindex`, всегда выставляя `parent_class_id: None`, `rate_kbps == ceil_kbps` и `burst_kb: None`.
- **Конкурентность ([pool.rs](crates/qos-pool/src/pool.rs), [worker.rs](crates/qos-pool/src/worker.rs)):** `QosPoolInner<K>` защищает метаданные коротким `std::sync::Mutex<PoolState<K>>`, который никогда не удерживается через `.await`. Netlink-вызовы сериализуются внутри `TcSocket::io_lock`, но составные многошаговые операции (`reconcile_interface`, `run_gc_pass`, `allocate_ref` после вытеснения) могут перемежаться между собой.
- **Сверка с ядром ([pool.rs](crates/qos-pool/src/pool.rs#L100-L201)):** `reconcile_interface` восстанавливает все листья через `upsert_htb_class` и удаляет сироты в `min_class..=max_class` по результату `dump_htb_classes` (который видит только корневые классы с `parent_class_id == None`).
- **Ошибки Netlink ([crates/nlink-tc/src/error.rs](crates/nlink-tc/src/error.rs#L41-L43)):** `TcError::is_not_found()` объединяет `ENOENT` и `ENODEV`.

```mermaid
flowchart LR
    CALLER["Caller (DPI / Policy)"] -->|"allocate(qos, wans, client)"| POOL["QosPoolInner"]
    POOL -->|"Mutex<PoolState>"| ALLOC["ClassAllocator\n(flat BucketKey -> ClassId)"]
    POOL -->|"Mutex<PoolState>"| IFACE["InterfaceTable"]
    POOL -->|"upsert_htb_class\ndump_htb_classes\ndelete_htb_classes_batch"| SOCK["nlink-tc::TcSocket"]
    SOCK --> KERNEL["Linux sch_htb\n(flat leaves under 1:)"]
```

## 4. Proposed Changes

### 4.1. Структурные изменения и границы модулей

Изменения остаются внутри `crates/qos-pool` и минимального расширения `TcError` в `crates/nlink-tc`:

- `crates/nlink-tc/src/error.rs`: добавить `TcError::is_no_device()` (`ENODEV`) и `TcError::is_missing_object()` (`ENOENT`), сохраняя существующий `TcError::is_not_found()` без изменений.
- `crates/qos-pool/src/types.rs`: добавить `ScopeId`, `RateTier<K>`, `DirChain<K>`, `HierarchicalQos<K>`; расширить `PoolConfig` и `PoolMetrics`.
- `crates/qos-pool/src/error.rs`: добавить `PoolError::InvalidHierarchy(&'static str)`.
- `crates/qos-pool/src/allocator.rs`: заменить плоский `BucketKey<K>` на двухуровневую модель узлов `NodeKey<K>` (`Inner` и `Leaf`), ввести `child_slots`, `depth`, проверку ёмкости до мутации и перебор обоих родителей через `parent_ids()`.
- `crates/qos-pool/src/iface.rs`: обобщить построение целей и `HtbClassSpec` с `NodeKey<K>`, `parent_class_id`, `rate_kbps`, `ceil_kbps` и `burst_kb`.
- `crates/qos-pool/src/pool.rs`: добавить `netlink_op_lock`, `allocate_hierarchical` / `allocate_hierarchical_ref`, транслировать плоский `allocate` в `DirChain::Flat`, перевести `reconcile_interface` на `dump_htb_classes_with_parent` с топологическим удалением снизу вверх и восстановлением сверху вниз.
- `crates/qos-pool/src/worker.rs`: обновить `run_gc_pass` под `NodeKey<K>`, сортировку удалений по убыванию глубины и захват `netlink_op_lock`.

### 4.2. Публичные типы и compile-time инварианты

Вместо runtime-флага `may_be_parent: bool` иерархическая роль узла кодируется в типе `DirChain<K>` (согласно [AGENTS.md](agentic/AGENTS.md)):

```rust
/// Логический идентификатор правила или области бакета.
/// Разводит разные правила с одинаковой скоростью (например, Streaming 20M и Games 20M).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, PartialOrd, Ord)]
pub struct ScopeId(pub u64);

impl ScopeId {
    /// Контекст по умолчанию для плоского `allocate` и анонимного шаринга.
    pub const ANONYMOUS: Self = Self(0);
}

/// Один уровень ограничения скорости (Download или Upload).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RateTier<K = ClientKey> {
    pub scope: ScopeId,
    /// `None` — общий пул на всю LAN; `Some(k)` — отдельный лимит на устройство.
    pub client: Option<K>,
    /// Потолок скорости (`ceil`) в kbps (строго `> 0`).
    pub ceil_kbps: u32,
    /// Опциональный burst/cburst в KiB (для дочерних классов рекомендуется `None`).
    pub burst_kb: Option<u32>,
}

/// Типобезопасное описание HTB-цепочки для одного направления.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub enum DirChain<K = ClientKey> {
    /// Без лимита в данном направлении (`default 1:ffff`).
    #[default]
    Unlimited,
    /// Одиночный плоский лист прямо под `root 1:` (0 `Inner`-классов).
    Flat(RateTier<K>),
    /// Один или несколько `Inner`-родителей (от внешнего к внутреннему) плюс лист:
    /// - `leaf: Some(t)` — выделенный лист под последним родителем;
    /// - `leaf: None` — общий `default leaf` под последним родителем (наследует его `ceil_kbps`).
    Hierarchical {
        parents: Vec<RateTier<K>>,
        leaf: Option<RateTier<K>>,
    },
}

/// Иерархический план шейпинга потока. Направления независимы по глубине и родителям.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct HierarchicalQos<K = ClientKey> {
    pub download: DirChain<K>,
    pub upload: DirChain<K>,
}
```

**Правила валидации `DirChain::validate(max_depth)`:**
- `Unlimited`: всегда валидно, фактическая глубина ядра = `0`.
- `Flat(t)`: `t.ceil_kbps > 0`, фактическая глубина ядра = `1`.
- `Hierarchical { parents, leaf }`:
  - `parents` не должен быть пустым (иначе `PoolError::InvalidHierarchy`).
  - Каждый элемент `parents` и `leaf` (если `Some`) имеет `ceil_kbps > 0` (иначе `PoolError::InvalidRate`).
  - **Фактическая глубина в ядре** равна `parents.len() + 1` (и при `leaf: None`, и при `leaf: Some(_)` под последним `Inner` создаётся ровно 1 лист). Требуется `parents.len() + 1 <= cfg.max_depth as usize`, иначе `PoolError::InvalidHierarchy`. Поскольку `cfg.max_depth <= 8`, лимит ядра `TC_HTB_MAXDEPTH = 8` никогда не превышается.
- `HierarchicalQos::is_unlimited()` истинно, когда оба направления равны `DirChain::Unlimited` (возвращается `QosToken` с `class_id() == 0` без обращения к аллокатору и Netlink).

**Контракт `ScopeId` для вызывающего кода:** один и тот же `ScopeId` не должен одновременно использоваться как `DirChain::Flat` и как элемент `DirChain::Hierarchical::parents`. Иначе потоки одного правила попадут в два независимых класса (отдельный плоский лист и отдельное поддерево). Правило, которое потенциально может иметь детей (`Lan`-правило или `Device Any`), вызывающий код всегда передаёт через `DirChain::Hierarchical` (`leaf: None`, если дочернего правила нет, и `leaf: Some(...)`, если оно есть).

**Изменения `PoolConfig`, `PoolMetrics`, `PoolError` (SemVer breaking change):**
- `PoolConfig` получает три `pub`-поля (с дефолтами в `PoolConfig::default()`):
  - `pub max_depth: u8` (`1..=8`, по умолчанию `3`);
  - `pub inner_child_base_rate_kbps: u32` (`>= 1`, по умолчанию `1_000`);
  - `pub leaf_child_base_rate_kbps: u32` (`>= 1`, по умолчанию `100`).
- `PoolMetrics` получает два `pub`-поля:
  - `pub active_inner_classes: usize`;
  - `pub idle_inner_classes: usize`.
- `PoolError` получает вариант `InvalidHierarchy(&'static str)`.
- Повышение версии крейта в `Cargo.toml` выполняет владелец репозитория отдельно; все внутренние конструкторы `PoolConfig` в тестах обновляются в рамках реализации.

**Методы `QosPool<K>`:**
- Существующие `allocate` и `allocate_ref` сохраняют сигнатуру и внутри строят `HierarchicalQos` из `DirChain::Flat` с `ScopeId::ANONYMOUS` (ноль `Inner`-классов, идентичное поведение).
- Новые методы:
  - `pub async fn allocate_hierarchical(&self, plan: HierarchicalQos<K>, wans: Option<&[WanId]>) -> Result<QosToken<K>, PoolError>`
  - `pub async fn allocate_hierarchical_ref(&self, plan: HierarchicalQos<K>, wans: Option<&[WanId]>) -> Result<Option<ClassId>, PoolError>`

### 4.3. Математика `rate` / `ceil` / `quantum` в Linux `sch_htb`

В Linux `sch_htb` родительский `ceil` ограничивает только заимствование (`borrowing`), а собственный `child.rate` гарантируется безусловно. Если `sum(child.rate) > parent.ceil`, потолок родителя пробивается. При `rate2quantum = 10` ([htb.rs](crates/nlink-tc/src/htb.rs#L33)) и `rate < 80 kbps` ядро пишет в `dmesg` предупреждение `HTB: quantum of class ... is small`.

Расчёт параметров:
- **Корневой узел (`parent == None`, глубина 0 — `Inner` или `Flat`):**
  - `eff_ceil = tier.ceil_kbps`, `eff_rate = tier.ceil_kbps`.
- **Дочерний узел под родителем `(parent_rate, parent_ceil)`:**
  - `eff_ceil = tier.ceil_kbps.min(parent_ceil)` (для `leaf: None` используется `parent_ceil`).
  - `cap = if is_inner { cfg.inner_child_base_rate_kbps } else { cfg.leaf_child_base_rate_kbps }`.
  - `eff_rate = (parent_rate / 16).max(1).min(cap).min(eff_ceil).max(1)`.

Инвариант: при числе активных детей `<= 16` у любого узла выполняется $\sum \text{child.rate} \le \text{parent.rate} \le \text{parent.ceil}$. На типовых скоростях (`>= 1.6 Mbps`) дочерний лист получает `rate = 100 kbps` (`quantum = 1250 B >= 1000 B`, без предупреждений `dmesg`) и выдерживает сотни одновременных хостов под родителем `30 Mbps`.

### 4.4. Внутренние структуры `ClassAllocator` и защита от `EBUSY`

Все `Inner` и `Leaf` узлы делят общий диапазон `min_class..=max_class`, что исключает коллизии `ClassId`:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Direction {
    Download,
    Upload,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct InnerKey<K> {
    pub(crate) dir: Direction,
    pub(crate) parent: Option<ClassId>,
    /// Для `Download` всегда `WanScope::Default`; для `Upload` хранит целевой `WanScope`.
    pub(crate) wans: WanScope,
    pub(crate) tier: RateTier<K>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct LeafDirBinding<K> {
    pub(crate) parent: Option<ClassId>,
    /// `None` соответствует `DirChain::Hierarchical { leaf: None }` (общий default leaf).
    pub(crate) tier: Option<RateTier<K>>,
    pub(crate) eff_rate_kbps: u32,
    pub(crate) eff_ceil_kbps: u32,
    pub(crate) burst_kb: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct LeafKey<K> {
    pub(crate) download: Option<LeafDirBinding<K>>,
    pub(crate) upload: Option<LeafDirBinding<K>>,
    pub(crate) wans: WanScope,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum NodeKey<K> {
    Inner(InnerKey<K>),
    Leaf(LeafKey<K>),
}
```

Каждый `SlotEntry<K>` хранит: `key: NodeKey<K>`, `refcount: u32` (только для `Leaf`), `child_slots: u32` (число занятых дочерних слотов — **и активных, и idle** — только для `Inner`), `depth: u8`, `idle_since: Option<Instant>`, `provisioned: bool`, `eff_rate_kbps: u32`, `eff_ceil_kbps: u32`.

**Ключевые инварианты аллокатора:**
1. **Занятость:** `slot.is_busy() == (slot.refcount > 0 || slot.child_slots > 0)`. Пока у `Inner` есть хоть один дочерний слот (включая находящийся в `idle_grace`), `Inner` не удаляется в GC и не вытесняется при eviction → `EBUSY` структурно невозможен.
2. **Двунаправленный учёт родителей:** `SlotEntry::parent_ids(&self) -> [Option<ClassId>; 2]` возвращает `0..=1` родителя для `Inner` и `0..=2` родителя (`download.parent`, `upload.parent`) для `Leaf`. Каждая операция (`allocate`, `rollback`, `evict`, `collect_expired`) обходит `parent_ids()`, поддерживая точный `child_slots` на обоих направлениях.
3. **Неразрушающая проверка ёмкости до мутации:** перед выделением цепочки из `N` новых слотов аллокатор проверяет `can_satisfy_new_slots(N)` — суммируя `free_list.len()` и число слотов, доступных через каскадное вытеснение idle-поддеревьев. Если слотов не хватает, возвращается `Err(PoolError::Exhausted)` **до** модификации `slots` и без вытеснения существующих записей.
4. **Синхронный `Drop`:** `QosToken::drop` по-прежнему выполняет только `release_ref(leaf_id)` под `Mutex<PoolState>` (ноль системных вызовов). `parent.child_slots` декрементируется позже, когда GC или eviction реально удаляет лист из `slots`; при достижении `child_slots == 0` у родителя выставляется `idle_since = Some(now)`.

### 4.5. Конкурентность, `netlink_op_lock` и самовосстановление

Чтобы исключить гонки между многошаговым вытеснением + пересозданием, конкурентным `ReusedExisting`, `run_gc_pass` и `reconcile_interface`:

- В `QosPoolInner<K>` добавляется **`netlink_op_lock: tokio::sync::Mutex<()>`**.
- **Hot path (`ProvisionPlan::Ready`)** и **`QosToken::drop`** никогда не захватывают `netlink_op_lock` — только короткий синхронный `Mutex<PoolState>`.
- **Slow path** (`ProvisionPlan::Sync` в `allocate_hierarchical_ref`, удаление в `run_gc_pass` и вся `reconcile_interface`) выполняется под `netlink_op_lock`:
  - `Mutex<PoolState>` по-прежнему никогда не удерживается через `.await` (порядок локов строго один: при необходимости `netlink_op_lock` → короткий `state.lock()` → drop `state` → `.await`).
  - В `allocate_hierarchical_ref`: если быстрый путь под `state.lock()` вернул `ProvisionPlan::Ready(id)`, возвращаем `id` немедленно. Иначе захватываем `netlink_op_lock`, повторно проверяем/выполняем аллокацию под `state.lock()` (если другая задача уже провижинила слот — возвращаем `Ready` без Netlink-вызовов!), затем отпускаем `state` и выполняем Netlink-план:
    1. Удалить вытесненные слоты на **всех** их старых `UP`-интерфейсах (включая совпадающие с новыми целями, так как `RTM_NEWTCLASS | NLM_F_REPLACE` не меняет `parent_class_id` и роль `Inner ↔ Leaf`).
    2. `ensure_htb_root` на нужных интерфейсах.
    3. `upsert_htb_parent_class` для всех `Inner` цепочки строго **сверху вниз (`depth = 0, 1, ...`)**.
    4. `upsert_htb_class` для `Leaf`.
    5. Под `state.lock()` выставить `provisioned = true`.
  - **Обработка `ENODEV` vs `ENOENT`:**
    - `err.is_no_device()` (`ENODEV`) → интерфейс исчез → `mark_iface_down(ifindex)`.
    - `err.is_missing_object()` (`ENOENT`) при `upsert_htb_class` с `parent_class_id.is_some()` → на `UP`-интерфейсе отсутствует родитель или qdisc → выполнить внутреннюю `reconcile_interface_locked(ifindex)` (1 попытка) вместо ошибочной пометки интерфейса `DOWN`.
  - **`run_gc_pass`:** под `netlink_op_lock` вызывает `collect_expired`, группирует классы по `ifindex`, сортирует по **`depth` по убыванию** (листья первыми) и вызывает `delete_htb_classes_batch`.
  - **`reconcile_interface_locked(ifindex)`:**
    1. Проверить/установить `htb 1: default ffff`.
    2. Снять под `state.lock()` списки `desired_inners` (отсортированы по `depth` по возрастанию) и `desired_leaves`.
    3. Вызвать `dump_htb_classes_with_parent(ifindex)`. Вычислить множество классов в `min_class..=max_class`, подлежащих удалению: сироты (отсутствуют в `desired`) + классы с **reparent drift** (`observed.parent_class_id != desired.parent_class_id`) и все их потомки внутри `min_class..=max_class`.
    4. Отсортировать удаляемые классы топологически **снизу вверх** (дети раньше родителей) и удалить через `delete_htb_classes_batch`. При `EBUSY` (например, внешний ручной класс вне `min_class..=max_class` прикреплён под управляемый класс) залогировать `tracing::warn!` без паники.
    5. Восстановить `desired_inners` сверху вниз (`upsert_htb_parent_class`), затем `desired_leaves` (`upsert_htb_class`).

```mermaid
flowchart TD
    subgraph LAN["br-lan (Download egress)"]
        LR["root 1: (default 1:ffff)"]
        P_R1["1:100 [inner] R1 LAN Streaming\nrate=30M ceil=30M"]
        P_R2D["1:101 [inner] R2 Kid1 Any\nrate=20M ceil=20M"]
        L105D["1:105 [leaf] Kid1 Streaming\nrate=100k ceil=10M + fq_codel"]
        L106D["1:106 [leaf] R1 default\nrate=100k ceil=30M + fq_codel"]
        L107D["1:107 [leaf] R2 Kid1 default\nrate=100k ceil=20M + fq_codel"]
        LR --> P_R1
        LR --> P_R2D
        P_R1 --> L105D
        P_R1 --> L106D
        P_R2D --> L107D
    end

    subgraph WAN["eth0 (Upload egress)"]
        WR["root 1: (default 1:ffff)"]
        P_R2U["1:102 [inner] R2 Kid1 Any\nrate=5M ceil=5M"]
        L105U["1:105 [leaf] Kid1 Streaming\nrate=100k ceil=2M + fq_codel"]
        L107U["1:107 [leaf] R2 Kid1 default\nrate=100k ceil=5M + fq_codel"]
        WR --> P_R2U
        P_R2U --> L105U
        P_R2U --> L107U
    end
```

## 5. Trade-offs

### Benefits
- **Точное соблюдение общих потолков:** сетевые (`Lan`) и хостовые (`Device Any`) лимиты не пробиваются суммой дочерних правил.
- **Один `ClassId` на поток:** eBPF/nftables/`ct mark` слой не усложняется, при этом Download и Upload строят независимые асимметричные деревья.
- **Нулевые миграции `ct mark`:** `DirChain::Hierarchical` с `leaf: None` исключает конвертацию `leaf ↔ inner` независимо от порядка прибытия потоков.
- **Отсутствие гонок ядра:** `netlink_op_lock` сериализует все slow-path мутации Netlink, сохраняя lock-free fast-path кэш и синхронный `Drop`.

### Costs and Risks
- **+1 `ClassId` на `Inner`-родитель:** каждый активный `Lan` или `Device Any` родитель занимает 1 дополнительный слот. В домашней сети это 5–25 слотов из 16 383 (`< 0.2%`).
- **Breaking изменение `PoolConfig` / `PoolMetrics` / `PoolError`:** требует обновления литералов `PoolConfig` и минорного SemVer bump (владелец репозитория повышает версию отдельно).
- **Ограничение дерева HTB (нет «ромбов»):** один поток не может одновременно иметь двух несовместимых родителей (`LAN Streaming` и `Device Any`) в одном направлении; порядок вложения фиксируется политикой движка правил Maxwell.
- **Сериализация slow-path Netlink:** `netlink_op_lock` выстраивает в очередь только редкие операции создания новых бакетов, GC и `reconcile`; `TcSocket::io_lock` уже сериализовал сырые сокетные вызовы, поэтому потеря пропускной способности минимальна.

### Alternatives Considered
- **Явный `ParentToken` в публичном API (`allocate_group` + `allocate_under`):** отклонён, так как заставляет вызывающий код поддерживать второй кэш/refcount для `Inner`-токенов и усложняет независимые деревья Download и Upload на одном `QosToken`.
- **Runtime-флаг `may_be_parent: bool` в плоском `Vec<RateTier>`:** отклонён на валидации в пользу compile-time enum `DirChain` (проще инварианты, невозможны невалидные промежуточные листья).
- **Динамическая конвертация `leaf → inner` при появлении первого ребёнка:** отклонена из-за необходимости снимать `fq_codel`, создавать sibling-лист и переписывать `ct mark` у живых соединений.

## 6. Implementation Plan

Реализация выполняется по процессу [WORKFLOW.md](agentic/WORKFLOW.md) (уровень **Standard change**, так как затронуты High-Risk Categories: **public API or interface** и **concurrency, shared state, or locking**; минимальный verification gate — `dependency`). Задачи переносятся в локальный `project/PLAN_qos_pool_hierarchy.md`.

### Task 1: Разграничение `ENODEV` и `ENOENT` в `nlink-tc`
- **Goal:** Дать `qos-pool` возможность отличать исчезновение интерфейса (`ENODEV`) от отсутствия qdisc/родительского класса (`ENOENT`).
- **Files to touch:** `crates/nlink-tc/src/error.rs`
- **Approach:** Добавить методы `pub fn is_no_device(&self) -> bool` (`code == libc::ENODEV`) и `pub fn is_missing_object(&self) -> bool` (`code == libc::ENOENT`). Сохранить `is_not_found()` как `self.is_no_device() || self.is_missing_object()`.
- **Tips and hints:** Не ломать существующие тесты и контракт из `crates/nlink-tc/README.md`. Проверить `cargo test -p nlink-tc --lib`.
- **References:** [crates/nlink-tc/src/error.rs](crates/nlink-tc/src/error.rs#L32-L44), [crates/nlink-tc/README.md](crates/nlink-tc/README.md#L53).

### Task 2: Публичные типы иерархии, `PoolConfig`, `PoolMetrics` и `PoolError`
- **Goal:** Добавить `ScopeId`, `RateTier<K>`, `DirChain<K>`, `HierarchicalQos<K>`, `PoolError::InvalidHierarchy` и новые поля `PoolConfig` / `PoolMetrics`.
- **Files to touch:** `crates/qos-pool/src/types.rs`, `crates/qos-pool/src/error.rs`, `crates/qos-pool/src/lib.rs`, `crates/qos-pool/src/worker.rs` (обновить литерал `PoolConfig` в unit-тесте), `crates/qos-pool/tests/netns_pool.rs` (обновить литералы `PoolConfig`).
- **Approach:** Реализовать `DirChain::kernel_depth()`, `DirChain::validate(max_depth)`, `HierarchicalQos::validate(max_depth)`, `HierarchicalQos::is_unlimited()`, функцию расчёта дочернего `rate` (`child_rate_kbps`), валидацию новых полей `PoolConfig::validate()`. Реэкспортировать новые типы в `lib.rs`.
- **Tips and hints:** `Hierarchical { parents: vec![], .. }` обязан возвращать `PoolError::InvalidHierarchy`. Для `max_depth` проверять `1..=8`.
- **References:** [crates/qos-pool/src/types.rs](crates/qos-pool/src/types.rs), [crates/qos-pool/src/error.rs](crates/qos-pool/src/error.rs), [crates/nlink-tc/src/htb.rs](crates/nlink-tc/src/htb.rs#L123-L193).

### Task 3: Иерархический `ClassAllocator` с `Inner`/`Leaf`, `child_slots` и безопасным eviction
- **Goal:** Перевести `ClassAllocator<K>` на `NodeKey<K>` (`Inner` + `Leaf`), двунаправленный учёт `child_slots`, сухую проверку ёмкости перед вытеснением и топологически корректный `collect_expired` / `rollback`.
- **Files to touch:** `crates/qos-pool/src/allocator.rs`
- **Approach:**
  1. Заменить `BucketKey<K>` на `NodeKey<K>`, `InnerKey<K>`, `LeafKey<K>`, `LeafDirBinding<K>`.
  2. Добавить `SlotEntry::parent_ids(&self) -> [Option<ClassId>; 2]` и `is_busy()`.
  3. Реализовать `allocate_hierarchical(&mut self, plan, wans, cfg)` как единую транзакцию: сначала проверить `can_satisfy_new_slots(needed)` (с учётом каскадного освобождения `Inner` при вытеснении их idle-листьев), затем выделить/переиспользовать `Inner` для Download, `Inner` для Upload и финальный `Leaf`, инкрементируя `child_slots` у всех родителей.
  4. Вернуть структуру `HierAllocOutcome` со списком вытесненных узлов (`evicted: Vec<EvictedSlot>`), списком `Inner`-узлов к провижинингу (с глубиной) и `Leaf`-узлом.
  5. В `collect_expired`, `rollback_chain` и `evict_one_idle` обходить `parent_ids()`, уменьшать `child_slots` и при `child_slots == 0` ставить родителю `idle_since = Some(now)`.
  6. Обновить `counts()` для возврата `(active_total, idle_total, active_inner, idle_inner)`.
- **Tips and hints:** Проверять дедупликацию `Inner` при обратном порядке прибытия (`leaf: None` первый, затем `leaf: Some(...)`, и наоборот). Не забывать очищать `idle_since = None` у `Inner` при увеличении `child_slots` с `0` до `1`.
- **References:** [crates/qos-pool/src/allocator.rs](crates/qos-pool/src/allocator.rs).

### Task 4: Поддержка `NodeKey` и `HtbClassSpec` в `InterfaceTable`
- **Goal:** Научить `InterfaceTable` вычислять целевые интерфейсы и `HtbClassSpec` (с `parent_class_id`, `rate_kbps`, `ceil_kbps`, `burst_kb`) для `Inner` и `Leaf` узлов.
- **Files to touch:** `crates/qos-pool/src/iface.rs`
- **Approach:** Заменить методы `target_ifaces_for_bucket` и `desired_spec_for_ifindex` на варианты для `NodeKey<K>` (с учётом того, что `Inner(Download)` целится только в `lan_iface`, `Inner(Upload)` — только в WAN из `wans`, а `Leaf` — в оба направления независимо).
- **Tips and hints:** При `LeafDirBinding` на `lan_iface` и `wan_iface` поля `parent_class_id`, `rate_kbps`, `ceil_kbps`, `burst_kb` берутся строго из соответствующего направления (`download` или `upload`).
- **References:** [crates/qos-pool/src/iface.rs](crates/qos-pool/src/iface.rs#L205-L286).

### Task 5: `netlink_op_lock`, `allocate_hierarchical`, иерархический `reconcile_interface` и `run_gc_pass`
- **Goal:** Связать аллокатор, `InterfaceTable` и `TcSocket` с полной защитой от гонок, `EBUSY` и `reparent drift`.
- **Files to touch:** `crates/qos-pool/src/pool.rs`, `crates/qos-pool/src/worker.rs`
- **Approach:**
  1. Добавить `netlink_op_lock: tokio::sync::Mutex<()>` в `QosPoolInner`.
  2. Реализовать `allocate_hierarchical` / `allocate_hierarchical_ref` (fast-path без `netlink_op_lock`; slow-path под `netlink_op_lock` с повторной проверкой `Ready`, удалением вытесненных слотов на всех их старых `UP`-интерфейсах, `upsert_htb_parent_class` сверху вниз, `upsert_htb_class` для листа, обработкой `ENODEV` vs `ENOENT`, rollback при жёстких ошибках).
  3. Перевести плоский `allocate_ref` на обёртку над `allocate_hierarchical_ref` (`DirChain::Flat`).
  4. Переписать `reconcile_interface` (захват `netlink_op_lock` + внутренний `reconcile_interface_locked`): `dump_htb_classes_with_parent`, вычисление сирот и `reparent drift` с топологической сортировкой снизу вверх (`filter_scoped_cleanup_order`), `delete_htb_classes_batch` (логировать `EBUSY`), затем `upsert_htb_parent_class` сверху вниз и `upsert_htb_class` для листьев.
  5. Обновить `run_gc_pass` под `netlink_op_lock` и сортировку удаляемых ID по убыванию `depth`.
- **Tips and hints:** Никогда не вызывать `.await` с удерживаемым `Mutex<PoolState>`. При вызове `reconcile_interface_locked` из slow-path `allocate` использовать внутреннюю функцию, чтобы не словить deadlock на `netlink_op_lock`!
- **References:** [crates/qos-pool/src/pool.rs](crates/qos-pool/src/pool.rs), [crates/qos-pool/src/worker.rs](crates/qos-pool/src/worker.rs), [crates/nlink-tc/src/socket.rs](crates/nlink-tc/src/socket.rs#L401-L578), [crates/nlink-tc/tests/netns_htab.rs](crates/nlink-tc/tests/netns_htab.rs#L201-L292).

### Task 6: Rootless netns E2E-тесты и актуализация документации
- **Goal:** Подтвердить работу иерархии на реальном ядре Linux (`sch_htb` + `fq_codel`) и обновить документацию `qos-pool`.
- **Files to touch:** `crates/qos-pool/tests/netns_pool.rs`, `docs/QOS_POOL_ARCHITECTURE.md`, `crates/qos-pool/README.md`
- **Approach:** Добавить 4 новых интеграционных теста в `netns_pool.rs` (см. §8), используя `dump_htb_classes_with_parent` и `tc class show`. Обновить `docs/QOS_POOL_ARCHITECTURE.md` и `crates/qos-pool/README.md` под новые типы и инварианты.
- **Tips and hints:** Запускать через `./run-tests.sh nlink-tc qos-pool` (не голый `cargo test`, см. `docs/TESTING_NOTES.md`), плюс `just fmt-check` и `just lint`.
- **References:** [docs/TESTING_NOTES.md](docs/TESTING_NOTES.md), [crates/qos-pool/tests/netns_pool.rs](crates/qos-pool/tests/netns_pool.rs), [docs/QOS_POOL_ARCHITECTURE.md](docs/QOS_POOL_ARCHITECTURE.md).

## 7. Implementation Guidance

### Approach Rationale
- **Почему `DirChain` enum вместо `may_be_parent: bool`:** устраняет целый класс runtime-ошибок и делает семантику «общий `default leaf` под родителем» (`leaf: None`) явной в типе.
- **Почему `child_slots` включает и `idle`-детей:** пока дочерний лист ждёт истечения `idle_grace`, его HTB-класс всё ещё существует в ядре. Учёт `idle`-детей в `child_slots` гарантирует, что родитель никогда не будет удалён раньше ребёнка и ядро не вернёт `EBUSY`.
- **Почему `netlink_op_lock` поверх `TcSocket::io_lock`:** `io_lock` защищает один Netlink-запрос/ответ, но не защищает составную последовательность «удалить старый класс → создать родителя → создать лист» или «снять снимок → сдампить ядро → удалить сироты». Отдельный `netlink_op_lock` на slow-path устраняет обе гонки при нулевой цене на hot-path.

### Prerequisites
- Знание правил Linux `sch_htb`: `rate` (гарантированная полоса) vs `ceil` (потолок заимствования), запрет `RTM_DELTCLASS` при наличии детей (`EBUSY`), невозможность смены `tcm_parent` через `NLM_F_REPLACE`, жёсткий лимит глубины `TC_HTB_MAXDEPTH = 8`.
- Знакомство с примером иерархии в [crates/nlink-tc/tests/netns_htab.rs](crates/nlink-tc/tests/netns_htab.rs#L201-L292) (`htb_parent_cap_child_leaves_and_ordered_deletion`).

### Tips and Hints
- **`burst_kb` на дочерних классах:** в [htb.rs](crates/nlink-tc/src/htb.rs#L159-L171) явный `burst_kb` задаёт одинаковый размер и для `burst` (`rate`), и для `cburst` (`ceil`). При малом `rate_kbps` у дочернего класса (`100 kbps`) большой `burst_kb` раздувает `buffer` в тиках. Оставляйте `burst_kb: None` для дочерних классов по умолчанию.
- **Порядок блокировок:** строго `netlink_op_lock` (async) → `state.lock()` (sync, без `.await`) → drop `state` → Netlink `.await`. Никогда не захватывать `netlink_op_lock` внутри `state.lock()` и не вызывать внешнюю `reconcile_interface` (берущую `netlink_op_lock`) изнутри функции, которая уже держит `netlink_op_lock`.
- **Команды проверки ([TESTING_NOTES.md](docs/TESTING_NOTES.md)):**
  - Unit-тесты без netns: `./crates/qos-pool/run-tests.sh -u`
  - Полный прогон затронутых крейтов (unit + rootless netns): `./run-tests.sh nlink-tc qos-pool`
  - Линт и формат: `just fmt-check && just lint`

### Reference Material
- [docs/FIREWALL_DESIGN_RU.md](docs/FIREWALL_DESIGN_RU.md) — пользовательские требования к иерархии `Lan` / `Device` и `Rate Limit`.
- [docs/QOS_POOL_ARCHITECTURE.md](docs/QOS_POOL_ARCHITECTURE.md) — текущая архитектура `qos-pool`.
- [docs/TESTING_NOTES.md](docs/TESTING_NOTES.md) — инфраструктура `unshare -Urn` и правила `run-tests.sh`.
- [crates/nlink-tc/src/socket.rs](crates/nlink-tc/src/socket.rs#L401-L578) — готовые методы `upsert_htb_parent_class` и `dump_htb_classes_with_parent`.
- [crates/nlink-tc/tests/netns_htab.rs](crates/nlink-tc/tests/netns_htab.rs#L201-L292) — рабочий тест иерархии HTB на реальном ядре.

## 8. Testing Strategy

Тестирование строится на существующей инфраструктуре из [TESTING_NOTES.md](docs/TESTING_NOTES.md) (`./run-tests.sh nlink-tc qos-pool`, `just fmt-check`, `just lint`) без новых тестовых харнесов.

### Unit Tests (`crates/nlink-tc`, `crates/qos-pool`)
- `nlink-tc/src/error.rs`: `is_no_device()` (`ENODEV`), `is_missing_object()` (`ENOENT`), сохранение `is_not_found()`.
- `qos-pool/src/types.rs`: валидация `DirChain` / `HierarchicalQos` (пустой `parents`, превышение `max_depth` с учётом `+1` листа, `ceil_kbps == 0`, `Unlimited`), формула `child_rate_kbps` на глубинах 1–3 и на медленных каналах (`< 1 Mbps`), валидация `PoolConfig`.
- `qos-pool/src/allocator.rs`:
  - Порядок прибытия (`leaf: None` → `leaf: Some(...)` и наоборот) даёт один общий `Inner` и раздельные листья.
  - Изоляция по `ScopeId` при одинаковом `ceil_kbps`.
  - Двунаправленный `Leaf` с двумя разными родителями корректно инкрементирует/декрементирует `child_slots` на обоих направлениях.
  - `Inner` не истекает в `collect_expired` и не вытесняется, пока `child_slots > 0`; после удаления последнего листа переходит в `idle_grace`.
  - Неразрушающий `PoolError::Exhausted`: при нехватке слотов на 3-уровневую цепочку ни один существующий idle-слот не теряется.
  - `rollback_chain` корректно откатывает неразделяемые `Leaf` и `Inner` снизу вверх.
- `qos-pool/src/pool.rs`: топологическая сортировка `filter_scoped_cleanup_order` (сироты + `reparent drift`, дети строго раньше родителей, классы вне `min_class..=max_class` не затрагиваются).

### End-to-End Tests (`crates/qos-pool/tests/netns_pool.rs`, rootless `unshare -Urn`)
1. **Несимметричное дерево Download vs Upload:** `allocate_hierarchical` с глубиной 2 на `dummy-lan` и глубиной 1 / `Unlimited` на `dummy-wan0`; проверка через `dump_htb_classes_with_parent` и `tc class show`.
2. **Общий `Lan`-родитель + `default leaf` + дочерний клиент:** проверка обоих порядков прибытия, поэтапный `drop`, отсутствие `EBUSY` в GC и полное удаление иерархии после `2 × idle_grace`.
3. **Emergency eviction со сменой родителя / роли:** тесный пул (3–4 слота), вытеснение старого дочернего листа и переиспользование его `ClassId` под другим родителем / под `root 1:` без ошибок ядра.
4. **Самовосстановление иерархии (`reconcile`):** внешнее удаление родителя, `tc qdisc del`, добавление ручного мусорного поддерева внутри `min_class..=max_class` + сохранение статических классов вне диапазона; проверка полного восстановления структуры через `dump_htb_classes_with_parent`.

### Invariant Checks (Acceptance Criteria для `PLAN_qos_pool_hierarchy.md`)
- Все 19 существующих unit-тестов и 4 существующих netns-теста `qos-pool` проходят (после обновления литералов `PoolConfig`).
- Все новые unit- и netns-тесты проходят под `./run-tests.sh nlink-tc qos-pool`.
- `just fmt-check` и `just lint` (`cargo clippy --all-targets --all-features -- -D warnings`) проходят с нулём предупреждений.
- Ни один `Inner`-класс в ядре не вызывает `EBUSY` при штатном GC или eviction.
- `QosToken::drop` не выполняет системных вызовов и не захватывает `netlink_op_lock`.

## 9. Open Questions

Открытых `blocking`-вопросов нет.

- *(non-blocking)* В будущем при необходимости явного управления `burst` отдельно для `rate` и `ceil` в `nlink-tc` можно добавить отдельное поле `cburst_kb: Option<u32>` в `HtbClassSpec`.

---

## Validation Record

- **Validated:** 2026-12-17 (по [VALIDATE.md](agentic/VALIDATE.md))
- **Findings:** `4 critical`, `5 warning`, `2 note`
- **Resolution:** Все замечания устранены в этой редакции:
  - **C1:** добавлен `netlink_op_lock` для сериализации slow-path Netlink-операций (`ProvisionPlan::Sync`, `run_gc_pass`, `reconcile_interface`).
  - **C2:** явно зафиксирован breaking SemVer статус расширений `PoolConfig`, `PoolMetrics` и `PoolError` (версионный bump выполняет пользователь).
  - **C3:** валидация переведена на фактическую глубину в ядре `parents.len() + 1 <= max_depth <= 8`.
  - **C4:** файл переименован в `docs/proposals/qos_pool_hierarchy.md`, ссылки переведены в относительные от корня репозитория, документ приведён к полному шаблону [ARCHITECT.md](agentic/ARCHITECT.md).
  - **W1:** runtime-флаг `may_be_parent: bool` заменён на compile-time enum `DirChain`.
  - **W2:** добавлен `SlotEntry::parent_ids()` для учёта обоих родителей у двунаправленных листьев.
  - **W3:** добавлена неразрушающая проверка ёмкости `can_satisfy_new_slots` до мутации/eviction.
  - **W4:** детализированы изменения `iface.rs`, `worker.rs`, `nlink-tc/src/error.rs` (`is_no_device`/`is_missing_object`) и обработка `EBUSY` при очистке сирот.
  - **W5:** добавлена рекомендация по `burst_kb: None` для дочерних классов.
  - **N1, N2:** зафиксированы обновления документации (`QOS_POOL_ARCHITECTURE.md`, `README.md`) и контракт использования `ScopeId`.
