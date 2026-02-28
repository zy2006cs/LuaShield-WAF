local _M = {
    name = "multipart_guard",
    version = "0.1.0"
}

function _M.init(config, global_config)
    -- No initialization needed for now
end

function _M.check(ctx, config)
    local method = ctx.method
    local content_type = ctx.content_type or ""
    
    -- 1. Content-Type Check
    if method == "POST" then
        -- If it looks like multipart but header is wrong/missing
        if not content_type:find("multipart/form-data", 1, true) then
            -- We only care if it claims to be multipart or if we want to enforce it for uploads
            -- But per design, we check if it IS multipart
            return { blocked = false }
        end
        
        -- 2. Boundary Validation
        local boundary = content_type:match("boundary=([^;]+)")
        if not boundary then
            return {
                blocked = true,
                attack_type = "Multipart Guard - Missing Boundary",
                rule_id = "multipart-001",
                evidence = content_type,
                action = "block",
                response_code = 400
            }
        end
        
        if #boundary > (config.max_boundary_len or 70) then
            return {
                blocked = true,
                attack_type = "Multipart Guard - Long Boundary",
                rule_id = "multipart-002",
                evidence = boundary,
                action = "block",
                response_code = 400
            }
        end
        
        if not boundary:match("^[%w%-_]+$") then
            return {
                blocked = true,
                attack_type = "Multipart Guard - Invalid Boundary",
                rule_id = "multipart-003",
                evidence = boundary,
                action = "block",
                response_code = 400
            }
        end
        
        -- Get Body Data
        local body = ctx.body
        if not body then
            return { blocked = false }
        end
        
        -- 3. Part Count Limit
        local part_count = 0
        for _ in body:gmatch("Content%-Disposition:") do
            part_count = part_count + 1
            if part_count > (config.max_parts or 10) then
                return {
                    blocked = true,
                    attack_type = "Multipart Guard - Too Many Parts",
                    rule_id = "multipart-004",
                    evidence = tostring(part_count),
                    action = "block",
                    response_code = 400
                }
            end
        end
        
        -- 4. Filename Safety Check
        if config.check_filename then
            for filename in body:gmatch('filename="([^"]+)"') do
                if filename:find("/") or filename:find("\\") then
                    return {
                        blocked = true,
                        attack_type = "Multipart Guard - Path Traversal in Filename",
                        rule_id = "multipart-005",
                        evidence = filename,
                        action = "block",
                        response_code = 400
                    }
                end
                
                if config.black_extensions then
                    local ext = filename:match("%.([^%.]+)$")
                    if ext then
                        ext = "." .. ext:lower()
                        for _, black_ext in ipairs(config.black_extensions) do
                            if ext == black_ext then
                                return {
                                    blocked = true,
                                    attack_type = "Multipart Guard - Dangerous Extension",
                                    rule_id = "multipart-006",
                                    evidence = filename,
                                    action = "block",
                                    response_code = 403
                                }
                            end
                        end
                    end
                end
            end
        end
        
        -- 5. Content-Type Forgery Detection
        if config.check_content_type then
            for ctype in body:gmatch("Content%-Type:%s*([%w%p]+)") do
                if ctype:match("php") or ctype:match("shell") then
                    return {
                        blocked = true,
                        attack_type = "Multipart Guard - Suspicious Content-Type",
                        rule_id = "multipart-007",
                        evidence = ctype,
                        action = "block",
                        response_code = 403
                    }
                end
            end
        end
        
        -- 6. Parameter Pollution Check
        if config.check_pollution then
            local seen = {}
            for name in body:gmatch('name="([^"]+)"') do
                if seen[name] then
                    return {
                        blocked = true,
                        attack_type = "Multipart Guard - Parameter Pollution",
                        rule_id = "multipart-008",
                        evidence = name,
                        action = "block",
                        response_code = 400
                    }
                end
                seen[name] = true
            end
        end
        
        -- 7. Chunked + Multipart Check
        if config.check_chunked then
            local transfer_encoding = ngx.req.get_headers()["Transfer-Encoding"]
            if transfer_encoding and transfer_encoding:lower() == "chunked" then
                return {
                    blocked = true,
                    attack_type = "Multipart Guard - Chunked Encoding",
                    rule_id = "multipart-009",
                    evidence = "chunked",
                    action = "block",
                    response_code = 411
                }
            end
        end
        
        -- 8. Lightweight Content Check (First 1KB)
        if config.check_content then
            local head = body:sub(1, 1024)
            if head:match("<%?php") or head:match("eval%(") or head:match("system%(") then
                return {
                    blocked = true,
                    attack_type = "Multipart Guard - Malicious Content",
                    rule_id = "multipart-010",
                    evidence = head:sub(1, 50),
                    action = "block",
                    response_code = 403
                }
            end
        end
    end
    
    return { blocked = false }
end

return _M
