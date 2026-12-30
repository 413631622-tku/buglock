// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title BugReportRegistry
/// @notice 漏洞回報去重與狀態鎖：同一份報告雜湊只能登記一次，
///         狀態只能 Open -> Triaged -> Fixed 單向推進，Fixed 為終態。
/// @dev 鏈上只存雜湊、回報者、狀態與時間戳；PoC、錄影、修補連結留在鏈下，
///      避免未修補漏洞細節提前公開。
contract BugReportRegistry {
    enum Status {
        None, // 0：不存在
        Open, // 1：已登記，待確認
        Triaged, // 2：維護者已確認／分類
        Fixed // 3：已修補，終態鎖定
    }

    struct Report {
        address reporter; // 回報者錢包
        Status status; // 目前狀態
        uint64 createdAt; // 登記時間戳
        uint64 updatedAt; // 最後狀態更新時間戳
    }

    /// @notice 維護者（部署者），唯一可推進狀態的地址
    address public immutable maintainer;

    /// @notice 已登記報告總數
    uint256 public reportCount;

    /// @notice 已進入 Fixed 的報告總數
    uint256 public fixedCount;

    /// @notice 報告雜湊 -> 報告資料
    mapping(bytes32 => Report) private reports;

    /// @notice 全部報告雜湊清單，供前端看板列出卡片
    bytes32[] private reportHashes;

    error NotMaintainer();
    error InvalidHash();
    error DuplicateReport(bytes32 reportHash);
    error ReportNotFound(bytes32 reportHash);
    error InvalidTransition(Status current, Status next);

    event ReportSubmitted(
        bytes32 indexed reportHash,
        address indexed reporter,
        uint256 reportCount
    );
    event StatusUpdated(
        bytes32 indexed reportHash,
        Status prevStatus,
        Status newStatus,
        uint256 fixedCount
    );

    modifier onlyMaintainer() {
        if (msg.sender != maintainer) revert NotMaintainer();
        _;
    }

    constructor() {
        maintainer = msg.sender;
    }

    /// @notice 登記一份漏洞報告（只上傳正規化內容的 keccak256 雜湊）
    /// @param reportHash 前端依正規化格式計算的報告雜湊
    function submitReport(bytes32 reportHash) external {
        if (reportHash == bytes32(0)) revert InvalidHash();

        Report storage r = reports[reportHash];
        if (r.status != Status.None) revert DuplicateReport(reportHash);

        uint64 nowTs = uint64(block.timestamp);
        r.reporter = msg.sender;
        r.status = Status.Open;
        r.createdAt = nowTs;
        r.updatedAt = nowTs;

        reportHashes.push(reportHash);
        unchecked {
            reportCount += 1;
        }
        emit ReportSubmitted(reportHash, msg.sender, reportCount);
    }

    /// @notice 推進報告狀態，僅維護者可呼叫，且只能單向、不可跳級或回退
    /// @param reportHash 報告雜湊
    /// @param nextStatus 目標狀態（Triaged = 2、Fixed = 3）
    function advanceStatus(bytes32 reportHash, Status nextStatus)
        external
        onlyMaintainer
    {
        Report storage r = reports[reportHash];
        Status current = r.status;
        if (current == Status.None) revert ReportNotFound(reportHash);

        bool valid =
            (current == Status.Open && nextStatus == Status.Triaged) ||
            (current == Status.Triaged && nextStatus == Status.Fixed);
        if (!valid) revert InvalidTransition(current, nextStatus);

        r.status = nextStatus;
        r.updatedAt = uint64(block.timestamp);

        if (nextStatus == Status.Fixed) {
            unchecked {
                fixedCount += 1;
            }
        }
        emit StatusUpdated(reportHash, current, nextStatus, fixedCount);
    }

    /// @notice 查詢單一報告；不存在時 status 為 None，前端據此做重複預檢
    function getReport(bytes32 reportHash)
        external
        view
        returns (Report memory)
    {
        return reports[reportHash];
    }

    /// @notice 分頁取得報告雜湊清單，供前端看板載入卡片
    /// @param offset 起始位置
    /// @param limit 最多回傳筆數
    function getReportHashes(uint256 offset, uint256 limit)
        external
        view
        returns (bytes32[] memory page)
    {
        uint256 total = reportHashes.length;
        if (offset >= total || limit == 0) {
            return new bytes32[](0);
        }
        uint256 end = offset + limit;
        if (end > total) end = total;

        page = new bytes32[](end - offset);
        for (uint256 i = offset; i < end; i++) {
            page[i - offset] = reportHashes[i];
        }
    }
}
