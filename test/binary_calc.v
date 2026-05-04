module binary_calculator (
    input [3:0] A, B,        // 4-bit inputs
    input [2:0] op,          // operation select
    output reg [3:0] result, // result
    output reg carry         // carry/borrow
);

always @(*) begin
    case(op)
        3'b000: begin // Addition
            {carry, result} = A + B;
        end

        3'b001: begin // Subtraction
            {carry, result} = A - B;
        end

        3'b010: begin // AND
            result = A & B;
            carry = 0;
        end

        3'b011: begin // OR
            result = A | B;
            carry = 0;
        end

        3'b100: begin // XOR
            result = A ^ B;
            carry = 0;
        end

        3'b101: begin // NOT A
            result = ~A;
            carry = 0;
        end

        default: begin
            result = 4'b0000;
            carry = 0;
        end
    endcase
end

endmodule