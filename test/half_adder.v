module half_adder (
    input wire A,
    input wire B,
    output wire SUM,
    output wire CARRY
);

// Sum = A XOR B
assign SUM = A ^ B;

// Carry = A AND B
assign CARRY = A & B;

endmodule